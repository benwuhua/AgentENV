//! Page-granular, append-only storage for a transient Firecracker memory upper.
//! The sparse LSMT index still decides which pages shadow the immutable template.
//! Server and ublk-daemon map the same sparse index; a fresh flock description
//! guards each transaction, including the complete pread/decode of a reader.
use crate::{backend::local::LocalFile, virtual_file::VirtualFile};
use anyhow::{bail, ensure, Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Error, ErrorKind};
use std::mem::size_of;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::Path;
use std::ptr::NonNull;
use std::sync::{Arc, Mutex, OnceLock};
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
fn lock(file: &File, exclusive: bool) -> Result<File> {
    // dup/try_clone would share the flock owner. Re-open this exact inode,
    // also safe when a sandbox is unlinked while its background GC finishes.
    let guard = File::open(format!("/proc/self/fd/{}", file.as_raw_fd()))?;
    let op = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    loop {
        if unsafe { libc::flock(guard.as_raw_fd(), op) } == 0 {
            return Ok(guard);
        }
        let e = Error::last_os_error();
        if e.kind() != ErrorKind::Interrupted {
            return Err(e.into());
        }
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
}
struct Batch {
    pages: Vec<(u32, Entry)>,
    bytes: Vec<u8>,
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
                if page.iter().any(|&b| b != 0) {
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
        let _guard = lock(&self.file, false)?;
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
        let _guard = lock(&self.file, true)?;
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

type Pending = Mutex<HashMap<(u64, u64), bool>>;
static PENDING: OnceLock<Pending> = OnceLock::new();
static GC_SLOTS: Semaphore = Semaphore::const_new(4);

pub struct PageUpper {
    header: LocalFile,
    core: Arc<Core>,
}
impl PageUpper {
    pub fn exists(path: &Path) -> bool {
        path.with_extension("page-map").is_file()
    }
    pub fn open(path: &Path, writer: bool) -> Result<Option<Self>> {
        if !crate::packed_upper::memory_upper_path(path) {
            return Ok(None);
        }
        let create = writer && std::env::var("AENV_RC1_MEMORY_STORE").as_deref() == Ok("page-lz4");
        if !create && !Self::exists(path) {
            return Ok(None);
        }
        let crc = std::env::var("AENV_RC1_PAGE_CRC").as_deref() == Ok("1");
        Self::open_mode(path, writer, create, crc)
    }
    fn open_mode(path: &Path, writer: bool, create: bool, crc: bool) -> Result<Option<Self>> {
        let native = File::open(path)?;
        let _creation = lock(&native, create)?;
        let map_path = path.with_extension("page-map");
        let data_path = path.with_extension("page-data");
        let size = native.metadata()?.len();
        ensure!(size >= PAGE as u64, "short sparse upper");
        let pages = u32::try_from((size - PAGE as u64).div_ceil(PAGE as u64))?;
        ensure!(pages > 0 && pages < u32::MAX - 3, "unsupported page count");
        let length = index_size(pages);
        if !map_path.is_file() {
            if !create || crate::packed_upper::PackedUpper::exists(path) {
                return Ok(None);
            }
            ensure!(
                native.metadata()?.blocks() * 512 <= PAGE as u64,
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
        let _guard = lock(&file, false)?;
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
        Ok(Some(Self {
            header: LocalFile::open_ro(path)?,
            core: Arc::new(Core {
                index,
                file,
                data: open(&data_path)?,
                pages,
                crc: h.crc != 0,
                writable: writer,
                id: (stat.dev(), stat.ino()),
            }),
        }))
    }
    pub async fn write_ranges(
        &self,
        ranges: Vec<(u64, usize)>,
        buffer: Vec<u8>,
    ) -> Result<Vec<u8>> {
        let core = self.core.clone();
        tokio::task::spawn_blocking(move || {
            let batch = Batch::encode(&ranges, &buffer, core.pages, core.crc)?;
            let _guard = lock(&core.file, true)?;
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
        self.header.size().await
    }
    async fn write_at(&self, _: u64, _: &[u8]) -> Result<usize> {
        bail!("read-only memory device")
    }
    async fn read_at(&self, offset: u64, len: usize) -> Result<Bytes> {
        let size = self.header.size().await?;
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
}
