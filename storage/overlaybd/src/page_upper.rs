//! Page-granular, append-only storage for a transient Firecracker memory upper.
//! The sparse LSMT index still decides which pages shadow the immutable template.
//! Readers sharing an open file description hold its flock through payload pread and decode.
#![allow(clippy::chunks_exact_to_as_chunks)] // Keep RC1's slice-based page loops.
use crate::{backend::local::LocalFile, virtual_file::VirtualFile};
use anyhow::{bail, ensure, Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use parking_lot::{Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Error, ErrorKind};
use std::mem::size_of;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::ptr::NonNull;
use std::sync::{Arc, OnceLock};
use tokio::sync::Semaphore;

const PAGE: usize = 4096;
const SEG: usize = 4 << 20;
const LIMIT: usize = 3840;
const READ_WINDOW: usize = 64 << 10;
const MOVE_BUDGET: usize = 256 << 10;
const MAGIC: [u8; 8] = *b"AENVP4K1";
const ZERO: u16 = 1;
const RAW: u16 = 2;
const LZ4: u16 = 3;

// The index is node-local, native-endian. Links encode index+1; zero is null.
// No Rust references into this mapping escape a file-lock critical section.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Header {
    magic: [u8; 8],
    pages: u32,
    crc: u32,
    segments: u32,
    active: u32,
    free: u32,
    allocated: u32,
    punches: u64,
    moved_pages: u64,
    reuses: u64,
    split_batches: u64,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Entry {
    offset: u64,
    crc: u32,
    next: u32,
    prev: u32,
    len: u16,
    flags: u16,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Segment {
    used: u32,
    live: u32,
    head: u32,
}

struct Mapping {
    ptr: NonNull<u8>,
    len: usize,
}
// Access is by value behind an OS flock, shared with other processes; the
// mapping is never truncated while live. The three disk structures contain
// only integer fields, have no padding, and accept every bit pattern.
unsafe impl Send for Mapping {}
unsafe impl Sync for Mapping {}
impl Mapping {
    fn new(file: &File, len: usize, writable: bool) -> Result<Self> {
        let prot = libc::PROT_READ | if writable { libc::PROT_WRITE } else { 0 };
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                prot,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(Error::last_os_error().into());
        }
        Ok(Self {
            ptr: NonNull::new(ptr.cast()).context("null page map")?,
            len,
        })
    }
    fn load<T: Copy>(&self, off: usize) -> T {
        assert!(off <= self.len - size_of::<T>());
        unsafe { std::ptr::read_unaligned(self.ptr.as_ptr().add(off).cast()) }
    }
    fn store<T: Copy>(&self, off: usize, v: T) {
        assert!(off <= self.len - size_of::<T>());
        unsafe { std::ptr::write_unaligned(self.ptr.as_ptr().add(off).cast(), v) }
    }
}
impl Drop for Mapping {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.ptr.as_ptr().cast(), self.len);
        }
    }
}
fn flock(file: &File, op: libc::c_int) -> std::io::Result<()> {
    loop {
        if unsafe { libc::flock(file.as_raw_fd(), op) } == 0 {
            return Ok(());
        }
        let e = Error::last_os_error();
        if e.kind() != ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

// Drop runs before the local guard fields are released. All readers on this
// Core share one OFD, so only the last reader may release its kernel lock.
struct SharedGuard<'a> {
    core: &'a Core,
    _local: RwLockReadGuard<'a, ()>,
}
impl Drop for SharedGuard<'_> {
    fn drop(&mut self) {
        let mut count = self.core.shared_flock_count.lock();
        *count -= 1;
        if *count == 0 {
            flock(&self.core.file, libc::LOCK_UN).expect("unlock shared page map");
        }
    }
}
struct ExclusiveGuard<'a> {
    file: &'a File,
    _local: RwLockWriteGuard<'a, ()>,
}
impl Drop for ExclusiveGuard<'_> {
    fn drop(&mut self) {
        flock(self.file, libc::LOCK_UN).expect("unlock exclusive page map");
    }
}
fn index_size(pages: u32) -> usize {
    // Even a maximally fragmented store cannot contain more live segments
    // than live pages, plus the append head and a GC destination.
    PAGE + pages as usize * size_of::<Entry>() + (pages as usize + 3) * size_of::<Segment>()
}
struct Core {
    file: File,
    index: Mapping,
    data: File,
    pages: u32,
    crc: bool,
    writable: bool,
    id: (u64, u64),
    native_id: (u64, u64),
    native_size: u64,
    data_id: (u64, u64),
    local_lock: RwLock<()>,
    shared_flock_count: Mutex<usize>,
}
struct Batch {
    pages: Vec<(u32, Entry)>,
    bytes: Vec<u8>,
}
fn is_zero_page(page: &[u8]) -> bool {
    let mut words = page.chunks_exact(16);
    let zero = words.all(|word| {
        #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
        {
            use std::arch::aarch64::{vld1q_u8, vmaxvq_u8};
            // A scalar u128 comparison can compile to two GPR loads on ARM64.
            // The chunk is exactly 16 bytes and the load permits unaligned input.
            unsafe { vmaxvq_u8(vld1q_u8(word.as_ptr())) == 0 }
        }
        #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
        {
            u128::from_ne_bytes(word.try_into().unwrap()) == 0
        }
    });
    zero && words.remainder().iter().all(|&b| b == 0)
}
impl Batch {
    fn encode(ranges: &[(u64, usize)], input: &[u8], total_pages: u32, crc: bool) -> Result<Self> {
        let mut batch = Self {
            pages: Vec::new(),
            bytes: Vec::new(),
        };
        let mut source = input;
        let mut scratch = [0u8; LIMIT];
        let mut count = 0;
        for &(offset, len) in ranges {
            ensure!(
                offset.is_multiple_of(PAGE as u64) && len.is_multiple_of(PAGE),
                "unaligned dirty range"
            );
            ensure!(
                offset
                    .checked_add(len as u64)
                    .is_some_and(|end| end <= u64::from(total_pages) * PAGE as u64),
                "dirty range outside upper"
            );
            count += len;
            ensure!(
                count <= SEG && len <= source.len(),
                "invalid dirty batch length"
            );
            let (part, rest) = source.split_at(len);
            source = rest;
            for (i, page) in part.chunks_exact(PAGE).enumerate() {
                let number = (offset / PAGE as u64) as u32 + i as u32;
                let mut e = Entry {
                    offset: batch.bytes.len() as u64,
                    flags: ZERO,
                    ..Entry::default()
                };
                if crc {
                    e.crc = crc32c::crc32c(page);
                }
                if !is_zero_page(page) {
                    let size = unsafe {
                        lz4_sys::LZ4_compress_default(
                            page.as_ptr().cast(),
                            scratch.as_mut_ptr().cast(),
                            PAGE as i32,
                            LIMIT as i32,
                        )
                    };
                    let bytes = if size > 0 {
                        e.flags = LZ4;
                        &scratch[..size as usize]
                    } else {
                        e.flags = RAW;
                        page
                    };
                    e.len = bytes.len() as u16;
                    batch.bytes.extend_from_slice(bytes);
                }
                batch.pages.push((number, e));
            }
        }
        Ok(batch)
    }
}
impl Core {
    fn lock_shared(&self) -> Result<SharedGuard<'_>> {
        let local = self.local_lock.read();
        let mut count = self.shared_flock_count.lock();
        if *count == 0 {
            flock(&self.file, libc::LOCK_SH)?;
        }
        *count += 1;
        Ok(SharedGuard {
            core: self,
            _local: local,
        })
    }
    fn lock_exclusive(&self) -> Result<ExclusiveGuard<'_>> {
        let local = self.local_lock.write();
        flock(&self.file, libc::LOCK_EX)?;
        Ok(ExclusiveGuard {
            file: &self.file,
            _local: local,
        })
    }
    fn hdr(&self) -> Header {
        self.index.load(0)
    }
    fn entry_pos(&self, n: u32) -> usize {
        assert!(n < self.pages);
        PAGE + n as usize * size_of::<Entry>()
    }
    fn entry(&self, n: u32) -> Entry {
        self.index.load(self.entry_pos(n))
    }
    fn put_entry(&self, n: u32, e: Entry) {
        self.index.store(self.entry_pos(n), e)
    }
    fn seg_pos(&self, id: u32) -> usize {
        assert!(id > 0 && u64::from(id) <= u64::from(self.pages) + 3);
        PAGE + self.pages as usize * size_of::<Entry>() + (id as usize - 1) * size_of::<Segment>()
    }
    fn seg(&self, id: u32) -> Segment {
        self.index.load(self.seg_pos(id))
    }
    fn put_seg(&self, id: u32, s: Segment) {
        self.index.store(self.seg_pos(id), s)
    }
    fn take_segment(&self, h: &mut Header) -> Result<u32> {
        h.allocated += 1;
        if h.free != 0 {
            let id = h.free;
            h.free = self.seg(id).head;
            h.reuses += 1;
            return Ok(id);
        }
        ensure!(
            u64::from(h.segments) < u64::from(self.pages) + 3,
            "page segment directory full"
        );
        h.segments += 1;
        Ok(h.segments)
    }
    fn replace(&self, n: u32, mut new: Entry) {
        let old = self.entry(n);
        if old.len != 0 {
            let id = (old.offset / SEG as u64) as u32 + 1;
            let mut s = self.seg(id);
            s.live -= u32::from(old.len);
            if old.prev == 0 {
                s.head = old.next;
            } else {
                let mut prev = self.entry(old.prev - 1);
                prev.next = old.next;
                self.put_entry(old.prev - 1, prev);
            }
            if old.next != 0 {
                let mut next = self.entry(old.next - 1);
                next.prev = old.prev;
                self.put_entry(old.next - 1, next);
            }
            self.put_seg(id, s);
        }
        if new.len != 0 {
            let id = (new.offset / SEG as u64) as u32 + 1;
            let mut s = self.seg(id);
            new.prev = 0;
            new.next = s.head;
            if s.head != 0 {
                let mut first = self.entry(s.head - 1);
                first.prev = n + 1;
                self.put_entry(s.head - 1, first);
            }
            s.head = n + 1;
            s.live += u32::from(new.len);
            self.put_seg(id, s);
        }
        self.put_entry(n, new);
    }
    // A <=4 MiB batch can cross at most one boundary. Allocate and pwrite
    // both spans before publishing any page or allocator changes.
    fn append(&self, mut batch: Batch, h: &mut Header) -> Result<()> {
        ensure!(self.writable);
        let mut cursor = 0usize;
        let mut spans = Vec::with_capacity(2);
        let mut id = h.active;
        let mut used = if id == 0 {
            0
        } else {
            self.seg(id).used as usize
        };
        let mut span_start = 0;
        let mut start_used = used;
        let mut fresh = false;
        for (_, e) in &mut batch.pages {
            let size = usize::from(e.len);
            if size == 0 {
                e.offset = 0;
                continue;
            }
            if id == 0 || used + size > SEG {
                if cursor > span_start {
                    spans.push((id, start_used, span_start, cursor, fresh));
                }
                id = self.take_segment(h)?;
                fresh = true;
                used = 0;
                start_used = 0;
                span_start = cursor;
            }
            e.offset = u64::from(id - 1) * SEG as u64 + used as u64;
            used += size;
            cursor += size;
        }
        if cursor > span_start {
            spans.push((id, start_used, span_start, cursor, fresh));
        }
        ensure!(
            cursor == batch.bytes.len() && spans.len() <= 2,
            "invalid append plan"
        );
        for &(sid, at, start, end, _) in &spans {
            self.data.write_all_at(
                &batch.bytes[start..end],
                u64::from(sid - 1) * SEG as u64 + at as u64,
            )?;
        }
        h.split_batches += u64::from(spans.len() == 2);
        for &(sid, at, start, end, new_segment) in &spans {
            let mut s = if new_segment {
                Segment::default()
            } else {
                self.seg(sid)
            };
            s.used = (at + end - start) as u32;
            self.put_seg(sid, s);
        }
        for (n, e) in batch.pages {
            self.replace(n, e);
        }
        h.active = if used == SEG { 0 } else { id };
        self.index.store(0, *h);
        Ok(())
    }
    fn decode(&self, e: Entry, encoded: &[u8], out: &mut [u8; PAGE]) -> Result<()> {
        match e.flags {
            0 | ZERO => out.fill(0),
            RAW => {
                ensure!(encoded.len() == PAGE, "invalid raw page");
                out.copy_from_slice(encoded);
            }
            LZ4 => {
                ensure!(
                    !encoded.is_empty() && encoded.len() <= LIMIT,
                    "invalid compressed length"
                );
                let n = unsafe {
                    lz4_sys::LZ4_decompress_safe(
                        encoded.as_ptr().cast(),
                        out.as_mut_ptr().cast(),
                        encoded.len() as i32,
                        PAGE as i32,
                    )
                };
                ensure!(n == PAGE as i32, "invalid LZ4 page");
            }
            _ => bail!("invalid page flags"),
        }
        if self.crc && e.flags != 0 {
            ensure!(crc32c::crc32c(out) == e.crc, "page CRC32C mismatch");
        }
        Ok(())
    }
    fn read(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        let _guard = self.lock_shared()?;
        let first = (offset / PAGE as u64) as u32;
        let count = ((offset % PAGE as u64) as usize + len).div_ceil(PAGE);
        let mut result = vec![0; len];
        let mut encoded = Vec::new();
        let mut decoded = [0u8; PAGE];
        let mut i = 0;
        while i < count {
            let begin = i;
            let e = self.entry(first + i as u32);
            let mut bytes = usize::from(e.len);
            i += 1;
            while e.len != 0 && i < count {
                let next = self.entry(first + i as u32);
                if next.len == 0
                    || next.offset != e.offset + bytes as u64
                    || bytes + usize::from(next.len) > READ_WINDOW
                {
                    break;
                }
                bytes += usize::from(next.len);
                i += 1;
            }
            encoded.resize(bytes, 0);
            if bytes != 0 {
                self.data.read_exact_at(&mut encoded, e.offset)?;
            }
            let mut at = 0;
            for page in begin..i {
                let n = first + page as u32;
                let e = self.entry(n);
                let size = usize::from(e.len);
                self.decode(e, &encoded[at..at + size], &mut decoded)?;
                at += size;
                let address = u64::from(n) * PAGE as u64;
                let start = address.max(offset);
                let end = (address + PAGE as u64).min(offset + len as u64);
                result[(start - offset) as usize..(end - offset) as usize].copy_from_slice(
                    &decoded[(start - address) as usize..(end - address) as usize],
                );
            }
        }
        Ok(result)
    }
    // Relocate at most 256 KiB (and 128 pages) per lock hold. Page locations
    // are reselected under the lock so a concurrent overwrite always wins.
    fn collect_some(&self) -> Result<bool> {
        let _guard = self.lock_exclusive()?;
        if self.file.metadata()?.nlink() == 0 {
            return Ok(false);
        }
        let mut h = self.hdr();
        let pressure = h.allocated > 16 && self.data.metadata()?.blocks() * 512 > 64 << 20;
        let victim = (1..=h.segments)
            .filter(|&id| id != h.active)
            .filter_map(|id| {
                let s = self.seg(id);
                (s.used > 0
                    && (s.live == 0 || (pressure && u64::from(s.live) * 5 < u64::from(s.used) * 3)))
                    .then_some((s.live, id, s))
            })
            .min_by(|(a, _, x), (b, _, y)| {
                (u64::from(*a) * u64::from(y.used)).cmp(&(u64::from(*b) * u64::from(x.used)))
            });
        let Some((_, id, s)) = victim else {
            return Ok(false);
        };
        if s.live == 0 {
            let rc = unsafe {
                libc::fallocate(
                    self.data.as_raw_fd(),
                    libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                    i64::from(id - 1) * SEG as i64,
                    SEG as i64,
                )
            };
            if rc != 0 {
                return Err(Error::last_os_error()).context("punch empty memory-upper segment");
            }
            self.put_seg(
                id,
                Segment {
                    head: h.free,
                    ..Segment::default()
                },
            );
            h.free = id;
            h.allocated -= 1;
            h.punches += 1;
            self.index.store(0, h);
            return Ok(true);
        }
        let mut entries = Vec::new();
        let mut head = s.head;
        let mut bytes = 0;
        while head != 0 && entries.len() < 128 {
            let n = head - 1;
            let e = self.entry(n);
            if bytes + usize::from(e.len) > MOVE_BUDGET {
                break;
            }
            entries.push((n, e));
            bytes += usize::from(e.len);
            head = e.next;
        }
        ensure!(!entries.is_empty(), "invalid segment reverse index");
        entries.sort_unstable_by_key(|(_, e)| e.offset);
        let mut buf = vec![0; bytes];
        let mut dest = 0;
        let mut i = 0;
        while i < entries.len() {
            let start = entries[i].1.offset;
            let mut size = usize::from(entries[i].1.len);
            i += 1;
            while i < entries.len()
                && entries[i].1.offset == start + size as u64
                && size + usize::from(entries[i].1.len) <= READ_WINDOW
            {
                size += usize::from(entries[i].1.len);
                i += 1;
            }
            self.data
                .read_exact_at(&mut buf[dest..dest + size], start)?;
            dest += size;
        }
        h.moved_pages += entries.len() as u64;
        self.append(
            Batch {
                pages: entries,
                bytes: buf,
            },
            &mut h,
        )?;
        Ok(true)
    }
}

type Pending = std::sync::Mutex<HashMap<(u64, u64), bool>>;
static PENDING: OnceLock<Pending> = OnceLock::new();
static GC_SLOTS: Semaphore = Semaphore::const_new(4);

// A slot serializes cold opens for one path. Removing it also detaches an
// in-flight open: its caller may finish, but cannot repopulate the cache.
type WriterSlot = Mutex<Option<Arc<PageUpper>>>;
static WRITER_CACHE: OnceLock<Mutex<HashMap<PathBuf, Arc<WriterSlot>>>> = OnceLock::new();

pub(crate) fn memory_upper_path(path: &Path) -> bool {
    path.file_name().is_some_and(|n| n == "upper.data")
        && path
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|n| n == "mem_overlaybd")
}

pub struct PageUpper {
    header: LocalFile,
    core: Arc<Core>,
}
impl PageUpper {
    pub fn exists(path: &Path) -> bool {
        path.with_extension("page-map").is_file()
    }
    /// Preserve the VirtualFile handle API; writer handles share the cached Core.
    pub fn open(path: &Path, writer: bool) -> Result<Option<Self>> {
        if writer {
            return Ok(Self::open_writer(path)?.map(|upper| Self {
                header: upper.header.clone_handle(),
                core: upper.core.clone(),
            }));
        }
        if !memory_upper_path(path) || !Self::exists(path) {
            return Ok(None);
        }
        Self::open_mode(path, false, false, false)
    }
    /// The server retains one mapped writer across pauses of the same sandbox.
    pub fn open_writer(path: &Path) -> Result<Option<Arc<Self>>> {
        if !memory_upper_path(path) {
            return Ok(None);
        }
        let create = std::env::var("AENV_RC1_MEMORY_STORE").as_deref() == Ok("page-lz4");
        if !create && !Self::exists(path) {
            if let Some(parent) = path.parent() {
                Self::evict_under(parent);
            }
            return Ok(None);
        }
        let crc = std::env::var("AENV_RC1_PAGE_CRC").as_deref() == Ok("1");
        // Resolve directory aliases but keep the basename: sidecars are siblings
        // of the named native file, even if upper.data itself is a symlink.
        let parent = path.parent().context("missing page upper directory")?;
        let key = std::fs::canonicalize(parent)?
            .join(path.file_name().context("missing upper filename")?);
        let writers = WRITER_CACHE.get_or_init(Default::default);
        let slot = {
            let mut cache = writers.lock();
            if let Some(slot) = cache.get(&key) {
                slot.clone()
            } else {
                cache.retain(|_, slot| {
                    // An opener or waiter owns the other reference. Never block
                    // the registry on an unrelated inode's creation flock.
                    Arc::strong_count(slot) != 1
                        || slot.try_lock().is_none_or(|stored| {
                            stored.as_ref().is_some_and(|u| {
                                u.core.file.metadata().map_or(true, |m| m.nlink() > 0)
                            })
                        })
                });
                cache.entry(key.clone()).or_default().clone()
            }
        };
        let mut stored = slot.lock();
        if let Some(upper) = stored.as_ref() {
            if upper.names_current_files(&key) {
                return Ok(Some(upper.clone()));
            }
        }
        *stored = None;
        *stored = Self::open_mode(&key, true, create, crc)?.map(Arc::new);
        Ok(stored.clone())
    }

    fn names_current_files(&self, path: &Path) -> bool {
        let matches = |p: &Path, id| {
            std::fs::metadata(p).is_ok_and(|m| m.nlink() > 0 && (m.dev(), m.ino()) == id)
        };
        std::fs::metadata(path).is_ok_and(|m| {
            m.nlink() > 0
                && (m.dev(), m.ino()) == self.core.native_id
                && m.len() == self.core.native_size
        }) && matches(&path.with_extension("page-map"), self.core.id)
            && matches(&path.with_extension("page-data"), self.core.data_id)
    }

    /// Drop the cache's reference before a sandbox directory is retired.
    /// Transactions already holding a Core keep their original files alive.
    pub fn evict_under(dir: &Path) {
        if let Some(writers) = WRITER_CACHE.get() {
            let resolved = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_owned());
            // munmap can shoot down TLBs on other CPUs. Release detached
            // mappings after unlocking the registry of unrelated sandboxes.
            let detached: Vec<_> = writers
                .lock()
                .extract_if(|path, _| path.starts_with(&resolved))
                .collect();
            drop(detached);
        }
    }
    fn open_mode(path: &Path, writer: bool, create: bool, crc: bool) -> Result<Option<Self>> {
        let native = File::open(path)?;
        // A private, short-lived OFD holds the creation lock until native drops.
        flock(&native, if create { libc::LOCK_EX } else { libc::LOCK_SH })?;
        let map_path = path.with_extension("page-map");
        let data_path = path.with_extension("page-data");
        let native_stat = native.metadata()?;
        let size = native_stat.len();
        ensure!(size >= PAGE as u64, "short sparse upper");
        let pages = u32::try_from((size - PAGE as u64).div_ceil(PAGE as u64))?;
        ensure!(pages > 0 && pages < u32::MAX - 3, "unsupported page count");
        let length = index_size(pages);
        if !map_path.is_file() {
            if !create {
                return Ok(None);
            }
            ensure!(
                native_stat.blocks() * 512 <= PAGE as u64,
                "cannot convert populated native memory upper"
            );
            let data = OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(&data_path)?;
            ensure!(data.metadata()?.len() == 0, "page payload without index");
            let temp = path.with_extension("page-map-new");
            let file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .open(&temp)?;
            file.set_len(length as u64)?;
            let mapping = Mapping::new(&file, length, true)?;
            mapping.store(
                0,
                Header {
                    magic: MAGIC,
                    pages,
                    crc: u32::from(crc),
                    ..Header::default()
                },
            );
            std::fs::rename(temp, &map_path)?;
        }
        let open = |p: &Path| OpenOptions::new().read(true).write(writer).open(p);
        let file = open(&map_path)?;
        flock(&file, libc::LOCK_SH)?;
        let stat = file.metadata()?;
        ensure!(stat.len() == length as u64, "invalid page map size");
        let index = Mapping::new(&file, length, writer)?;
        let h: Header = index.load(0);
        ensure!(
            h.magic == MAGIC
                && h.pages == pages
                && h.crc <= 1
                && h.active <= h.segments
                && h.free <= h.segments
                && h.segments <= pages + 3,
            "invalid page upper header"
        );
        let data = open(&data_path)?;
        let data_stat = data.metadata()?;
        let upper = Self {
            header: LocalFile::open_ro(path)?,
            core: Arc::new(Core {
                index,
                file,
                data,
                pages,
                crc: h.crc != 0,
                writable: writer,
                id: (stat.dev(), stat.ino()),
                native_id: (native_stat.dev(), native_stat.ino()),
                native_size: size,
                data_id: (data_stat.dev(), data_stat.ino()),
                local_lock: RwLock::new(()),
                shared_flock_count: Mutex::new(0),
            }),
        };
        flock(&upper.core.file, libc::LOCK_UN)?;
        Ok(Some(upper))
    }
    pub async fn write_ranges(
        &self,
        ranges: Vec<(u64, usize)>,
        buffer: Vec<u8>,
    ) -> Result<Vec<u8>> {
        let core = self.core.clone();
        tokio::task::spawn_blocking(move || {
            let batch = Batch::encode(&ranges, &buffer, core.pages, core.crc)?;
            let _guard = core.lock_exclusive()?;
            let mut h = core.hdr();
            core.append(batch, &mut h)?;
            Ok(buffer)
        })
        .await?
    }
    /// Run outside the pause transaction. Coalesce notifications by inode;
    /// a second pause during a sweep causes a fresh eligibility check.
    pub fn schedule_gc(&self) {
        let core = self.core.clone();
        let queue = PENDING.get_or_init(Default::default);
        {
            let mut pending = queue.lock().unwrap();
            if let Some(again) = pending.get_mut(&core.id) {
                *again = true;
                return;
            }
            pending.insert(core.id, false);
        }
        tokio::spawn(async move {
            let _slot = GC_SLOTS.acquire().await.expect("permanent GC semaphore");
            loop {
                let worker = core.clone();
                let done = tokio::task::spawn_blocking(move || -> Result<()> {
                    while worker.collect_some()? {
                        std::thread::yield_now();
                    }
                    Ok(())
                })
                .await;
                if !matches!(done, Ok(Ok(()))) {
                    tracing::warn!(?done, "page-upper segment reclamation failed");
                }
                let mut pending = queue.lock().unwrap();
                if let Some(true) = pending.insert(core.id, false) {
                    continue;
                }
                pending.remove(&core.id);
                break;
            }
        });
    }
}
#[async_trait]
impl VirtualFile for PageUpper {
    async fn size(&self) -> Result<u64> {
        Ok(self.core.native_size)
    }
    async fn write_at(&self, _: u64, _: &[u8]) -> Result<usize> {
        bail!("read-only memory device")
    }
    async fn read_at(&self, offset: u64, len: usize) -> Result<Bytes> {
        let size = self.core.native_size;
        if len == 0 || offset >= size {
            return Ok(Bytes::new());
        }
        let len = len.min((size - offset) as usize);
        let prefix = len.min((PAGE as u64).saturating_sub(offset) as usize);
        if prefix == len {
            return self.header.read_at(offset, len).await;
        }
        let core = self.core.clone();
        let bytes = tokio::task::spawn_blocking(move || {
            core.read(offset + prefix as u64 - PAGE as u64, len - prefix)
        })
        .await??;
        if prefix == 0 {
            return Ok(Bytes::from(bytes));
        }
        let mut buf = Vec::with_capacity(len);
        buf.extend_from_slice(&self.header.read_at(offset, prefix).await?);
        buf.extend(bytes);
        Ok(buf.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn random(size: usize, mut s: u64) -> Vec<u8> {
        let mut data = vec![0u8; size];
        for piece in data.chunks_mut(8) {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            piece.copy_from_slice(&s.to_le_bytes()[..piece.len()]);
        }
        data
    }
    fn native(dir: &Path, size: usize) -> Result<std::path::PathBuf> {
        let parent = dir.join("mem_overlaybd");
        std::fs::create_dir(&parent)?;
        let path = parent.join("upper.data");
        let file = File::create(&path)?;
        file.set_len((size + PAGE) as u64)?;
        file.write_all_at(&[0xab; PAGE], 0)?;
        Ok(path)
    }
    #[tokio::test]
    async fn page_upper_formats_overwrites_and_reopen() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = native(tmp.path(), SEG * 2)?;
        let w = PageUpper::open_mode(&path, true, true, true)?.unwrap();
        let mut bytes = vec![42; PAGE];
        bytes.extend(random(PAGE, 19));
        bytes.extend(vec![0; PAGE]);
        w.write_ranges(vec![(0, bytes.len())], bytes.clone())
            .await?;
        let reader = PageUpper::open_mode(&path, false, false, false)?.unwrap();
        assert_eq!(w.core.entry(0).flags, LZ4);
        assert!(usize::from(w.core.entry(0).len) <= LIMIT);
        assert_eq!(w.core.entry(1).flags, RAW);
        assert_eq!(w.core.entry(2).flags, ZERO);
        assert_eq!(
            reader.read_at(PAGE as u64 - 1, 2).await?.as_ref(),
            &[0xab, 42]
        );
        assert_eq!(
            reader
                .read_at(PAGE as u64 + 13, bytes.len() - 23)
                .await?
                .as_ref(),
            &bytes[13..bytes.len() - 10]
        );
        for value in [0, 85, 0, 39] {
            w.write_ranges(vec![(PAGE as u64, PAGE)], vec![value; PAGE])
                .await?;
            bytes[PAGE..2 * PAGE].fill(value);
            assert_eq!(
                reader.read_at(PAGE as u64, bytes.len()).await?.as_ref(),
                bytes
            );
        }
        assert!(w
            .write_ranges(vec![(1, PAGE)], vec![0; PAGE])
            .await
            .is_err());
        let raw = random(PAGE, 89);
        w.write_ranges(vec![(0, PAGE)], raw).await?;
        let e = w.core.entry(0);
        w.core.data.write_all_at(&[0, 0, 0, 0], e.offset)?;
        assert!(reader.read_at(PAGE as u64, PAGE).await.is_err());
        assert!(reader.read_at(reader.size().await?, 1).await?.is_empty());
        Ok(())
    }
    #[tokio::test]
    async fn page_upper_segments_relocate_punch_reuse_and_page_hashes() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = native(tmp.path(), 20 * SEG)?;
        let w = PageUpper::open_mode(&path, true, true, false)?.unwrap();
        let reader = PageUpper::open_mode(&path, false, false, true)?.unwrap();
        let n = 17 * SEG / PAGE;
        let mut expected = Vec::with_capacity(n);
        let mut at = 0;
        for (i, size) in std::iter::once(PAGE)
            .chain(std::iter::repeat_n(SEG, 16))
            .chain(std::iter::once(SEG - PAGE))
            .enumerate()
        {
            let bytes = random(size, i as u64 + 317);
            expected.extend(bytes.chunks_exact(PAGE).map(Sha256::digest));
            w.write_ranges(vec![(at as u64, size)], bytes).await?;
            at += size;
        }
        assert_eq!(w.core.hdr().segments, 17);
        assert!(w.core.hdr().split_batches > 0);
        w.core.data.sync_all()?;
        let before = w.core.data.metadata()?.blocks();
        let zero = Sha256::digest([0; PAGE]);
        let cut = 3 * SEG / 4;
        for (start, len) in [(0, SEG), (SEG, cut)] {
            w.write_ranges(vec![(start as u64, len)], vec![0; len])
                .await?;
            expected[start / PAGE..(start + len) / PAGE].fill(zero);
        }
        // Keep physical occupancy over 64 MiB after collecting the dead first
        // segment so the partially dead second segment must be relocated.
        let extra = random(SEG, 921);
        expected.extend(extra.chunks_exact(PAGE).map(Sha256::digest));
        w.write_ranges(vec![(at as u64, SEG)], extra).await?;
        let mut rounds = 0;
        while w.core.collect_some()? {
            rounds += 1;
            assert!(rounds < 100);
        }
        w.core.data.sync_all()?;
        assert!(w.core.hdr().punches >= 2);
        assert!(w.core.hdr().moved_pages >= SEG as u64 / (4 * PAGE as u64));
        assert!(w.core.data.metadata()?.blocks() < before);
        let marker = random(SEG, 997);
        expected[..SEG / PAGE].clone_from_slice(
            &marker
                .chunks_exact(PAGE)
                .map(Sha256::digest)
                .collect::<Vec<_>>(),
        );
        w.write_ranges(vec![(0, SEG)], marker).await?;
        assert!(w.core.hdr().reuses > 0);
        for (i, hashes) in expected.chunks(SEG / PAGE).enumerate() {
            let got = reader
                .read_at((PAGE + i * SEG) as u64, hashes.len() * PAGE)
                .await?;
            for (j, (bytes, hash)) in got.chunks_exact(PAGE).zip(hashes).enumerate() {
                assert_eq!(&Sha256::digest(bytes), hash, "segment {i} page {j}");
            }
        }
        Ok(())
    }

    #[test]
    fn page_upper_zero_test_includes_unaligned_words_and_tail() {
        let mut buf = [0u8; PAGE + 2];
        for len in [0, 1, 15, 16, 17, PAGE] {
            assert!(is_zero_page(&buf[1..1 + len]));
            for i in 0..len {
                buf[1 + i] = 0x80;
                assert!(!is_zero_page(&buf[1..1 + len]));
                buf[1 + i] = 0;
            }
        }
    }

    #[test]
    fn page_upper_flock_lasts_until_the_last_local_reader() -> Result<()> {
        const CHILD_PATH: &str = "AENV_TEST_PAGE_UPPER_FLOCK_PATH";
        const CHILD_STATE: &str = "AENV_TEST_PAGE_UPPER_FLOCK_STATE";
        if let Some(path) = std::env::var_os(CHILD_PATH) {
            let file = OpenOptions::new().read(true).write(true).open(path)?;
            let state = std::env::var(CHILD_STATE)?;
            for (op, allowed) in [
                (libc::LOCK_SH, state != "exclusive"),
                (libc::LOCK_EX, state == "unlocked"),
            ] {
                match flock(&file, op | libc::LOCK_NB) {
                    Ok(()) => {
                        assert!(allowed, "external process unexpectedly acquired {op}");
                        flock(&file, libc::LOCK_UN)?;
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => assert!(!allowed),
                    Err(e) => return Err(e.into()),
                }
            }
            return Ok(());
        }

        let tmp = tempfile::tempdir()?;
        let path = native(tmp.path(), SEG)?;
        let upper = PageUpper::open_mode(&path, true, true, false)?.unwrap();
        let probe = |state| -> Result<()> {
            let child = std::process::Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "page_upper::tests::page_upper_flock_lasts_until_the_last_local_reader",
                ])
                .env(CHILD_PATH, path.with_extension("page-map"))
                .env(CHILD_STATE, state)
                .output()?;
            assert!(
                child.status.success(),
                "{}",
                String::from_utf8_lossy(&child.stdout)
            );
            assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));
            Ok(())
        };
        let reader1 = upper.core.lock_shared()?;
        let reader2 = upper.core.lock_shared()?;
        drop(reader1);
        assert!(upper.core.local_lock.try_write().is_none());
        probe("shared")?;
        drop(reader2);
        probe("unlocked")?;
        let writer = upper.core.lock_exclusive()?;
        probe("exclusive")?;
        drop(writer);
        probe("unlocked")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn page_upper_concurrent_reads_writes_and_gc_preserve_page_hashes() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = native(tmp.path(), SEG)?;
        let writer = Arc::new(PageUpper::open_mode(&path, true, true, true)?.unwrap());
        let other = Arc::new(PageUpper::open_mode(&path, false, false, false)?.unwrap());
        let images = [random(SEG, 723), random(SEG, 1237)];
        let hashes = Arc::new(images.each_ref().map(|img| {
            img.chunks_exact(PAGE)
                .map(Sha256::digest)
                .collect::<Vec<_>>()
        }));
        for img in &images {
            writer.write_ranges(vec![(0, SEG)], img.clone()).await?;
        }
        let readers = [writer.clone(), writer.clone(), other.clone(), other];
        let barrier = Arc::new(tokio::sync::Barrier::new(readers.len() + 2));
        let mut tasks = tokio::task::JoinSet::new();
        const ROUNDS: usize = 16;
        for (index, reader) in readers.into_iter().enumerate() {
            let hashes = hashes.clone();
            let barrier = barrier.clone();
            tasks.spawn(async move {
                for round in 0..ROUNDS {
                    barrier.wait().await;
                    let page = (index * 251 + round * 73) % (SEG / PAGE - 64);
                    let got = reader
                        .read_at(((page + 1) * PAGE) as u64, 64 * PAGE)
                        .await?;
                    assert_eq!(got.len(), 64 * PAGE);
                    let generation = usize::from(Sha256::digest(&got[..PAGE]) != hashes[0][page]);
                    for (i, page_bytes) in got.chunks_exact(PAGE).enumerate() {
                        assert_eq!(Sha256::digest(page_bytes), hashes[generation][page + i]);
                    }
                }
                Ok::<_, anyhow::Error>(())
            });
        }
        let gc = writer.core.clone();
        let gc_barrier = barrier.clone();
        tasks.spawn(async move {
            for _ in 0..ROUNDS {
                gc_barrier.wait().await;
                let worker = gc.clone();
                tokio::task::spawn_blocking(move || worker.collect_some()).await??;
            }
            Ok(())
        });
        let w = writer.clone();
        tasks.spawn(async move {
            for round in 0..ROUNDS {
                barrier.wait().await;
                w.write_ranges(vec![(0, SEG)], images[round % 2].clone())
                    .await?;
            }
            Ok(())
        });
        tokio::time::timeout(std::time::Duration::from_secs(60), async {
            while let Some(task) = tasks.join_next().await {
                task??;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        assert!(writer.core.hdr().punches > 0);
        Ok(())
    }

    #[test]
    fn page_upper_writer_cache_validates_replacement_and_releases_fds() -> Result<()> {
        fn named_map_fds(id: (u64, u64)) -> Result<usize> {
            Ok(std::fs::read_dir("/proc/self/fd")?
                .filter_map(|e| std::fs::metadata(e.ok()?.path()).ok())
                .filter(|m| (m.dev(), m.ino()) == id)
                .count())
        }
        let tmp = tempfile::tempdir()?;
        let path = native(tmp.path(), SEG)?;
        drop(PageUpper::open_mode(&path, true, true, false)?);
        let a = PageUpper::open_writer(&path)?.unwrap();
        let id = a.core.id;
        let b = PageUpper::open_writer(&path)?.unwrap();
        assert!(Arc::ptr_eq(&a, &b));
        assert!(Arc::ptr_eq(
            &a.core,
            &PageUpper::open(&path, true)?.unwrap().core
        ));
        assert_eq!(named_map_fds(id)?, 1);
        drop(b);

        // Reuse the same path while the old inode is still linked elsewhere.
        std::fs::rename(path.parent().unwrap(), tmp.path().join("old"))?;
        native(tmp.path(), SEG)?;
        drop(PageUpper::open_mode(&path, true, true, false)?);
        let replacement = PageUpper::open_writer(&path)?.unwrap();
        assert_ne!(replacement.core.id, id);
        drop(a);
        assert_eq!(named_map_fds(id)?, 0);
        let id = replacement.core.id;
        let weak = Arc::downgrade(&replacement);
        drop(replacement);
        assert!(weak.upgrade().is_some());

        let neighbor = tempfile::tempdir()?;
        let other_path = native(neighbor.path(), SEG)?;
        drop(PageUpper::open_mode(&other_path, true, true, false)?);
        let other = PageUpper::open_writer(&other_path)?.unwrap();
        PageUpper::evict_under(tmp.path());
        assert!(weak.upgrade().is_none());
        assert_eq!(named_map_fds(id)?, 0);
        assert!(Arc::ptr_eq(
            &other,
            &PageUpper::open_writer(&other_path)?.unwrap()
        ));

        // An external unlink bypasses evict_under. The next insertion prunes it.
        let other_id = other.core.id;
        drop(other);
        std::fs::remove_dir_all(other_path.parent().unwrap())?;
        assert_eq!(named_map_fds(other_id)?, 1);
        drop(PageUpper::open_writer(&path)?.unwrap());
        assert_eq!(named_map_fds(other_id)?, 0);
        PageUpper::evict_under(tmp.path());
        Ok(())
    }
}
