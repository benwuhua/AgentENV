//! Experimental mutable memory-upper payload on a native ext4 file.
//! The existing sparse upper header and OverlayBD ownership index stay authoritative.
//! A single paused VM writes its own upper. File locks coordinate readers and the writer.
use crate::backend::local::LocalFile;
const HEADER_SIZE: u64 = 4096;
use crate::virtual_file::VirtualFile;
use anyhow::{bail, ensure, Context, Result};
use async_trait::async_trait;
use bytes::Bytes;
use std::fs::{File, OpenOptions};
use std::io::{Error, ErrorKind};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const CHUNK: usize = 65536;
const RECORD: u64 = 16;
const MAGIC: &[u8; 8] = b"AENVPK01";

struct Lock<'a>(&'a File);
impl<'a> Lock<'a> {
    fn acquire(file: &'a File, exclusive: bool) -> Result<Self> {
        let op = if exclusive {
            libc::LOCK_EX
        } else {
            libc::LOCK_SH
        };
        loop {
            if unsafe { libc::flock(file.as_raw_fd(), op) } == 0 {
                return Ok(Self(file));
            }
            let err = Error::last_os_error();
            if err.kind() != ErrorKind::Interrupted {
                return Err(err.into());
            }
        }
    }
}
impl Drop for Lock<'_> {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}
struct Store {
    path: PathBuf,
    map: File,
    payload: File,
    lz4: bool,
}
pub struct PackedUpper {
    header: LocalFile,
    store: Arc<Store>,
}
#[derive(Clone, Copy)]
struct Entry {
    len: usize,
    slot: u32,
    raw: bool,
    crc: u32,
    pages: u16,
}
fn read_entry(map: &File, chunk: u64) -> Result<Entry> {
    let mut bytes = [0u8; 16];
    map.read_exact_at(&mut bytes, RECORD + chunk * RECORD)?;
    let value = u32::from_le_bytes(bytes[..4].try_into()?);
    let entry = Entry {
        len: (value & 0x1ffff) as usize,
        slot: (value >> 17) & 1,
        raw: (value & (1 << 18)) != 0,
        crc: u32::from_le_bytes(bytes[4..8].try_into()?),
        pages: u16::from_le_bytes(bytes[8..10].try_into()?),
    };
    ensure!(
        value >> 19 == 0 && entry.len <= CHUNK && (entry.pages == 0) == (entry.len == 0),
        "invalid extent descriptor"
    );
    Ok(entry)
}
fn pack_entry(e: Entry) -> [u8; 16] {
    let mut b = [0; 16];
    let flags = (e.len as u32) | (e.slot << 17) | (u32::from(e.raw) << 18);
    b[..4].copy_from_slice(&flags.to_le_bytes());
    b[4..8].copy_from_slice(&e.crc.to_le_bytes());
    b[8..10].copy_from_slice(&e.pages.to_le_bytes());
    b
}
fn position(chunk: u64, slot: u32) -> u64 {
    (chunk * 2 + u64::from(slot)) * CHUNK as u64
}
fn decode(payload: &File, chunk: u64, e: Entry, dst: &mut [u8]) -> Result<()> {
    if e.len == 0 {
        dst.fill(0);
        return Ok(());
    }
    if e.raw {
        ensure!(e.len == CHUNK);
        payload.read_exact_at(dst, position(chunk, e.slot))?;
    } else {
        let mut compressed = vec![0; e.len];
        payload.read_exact_at(&mut compressed, position(chunk, e.slot))?;
        let n = unsafe {
            lz4_sys::LZ4_decompress_safe(
                compressed.as_ptr().cast(),
                dst.as_mut_ptr().cast(),
                e.len as i32,
                CHUNK as i32,
            )
        };
        ensure!(n == CHUNK as i32, "invalid LZ4 payload");
    }
    ensure!(
        crc32c::crc32c(dst) == e.crc,
        "upper extent checksum mismatch"
    );
    Ok(())
}
impl Store {
    fn range(&self, offset: u64, count: usize) -> Result<Vec<u8>> {
        // A lock on a freshly opened description also synchronizes readers of this same handle.
        let lock_file = File::open(&self.path)?;
        let _lock = Lock::acquire(&lock_file, false)?;
        let mut dst = vec![0; count];
        let mut buf = vec![0; CHUNK];
        let mut at = 0;
        while at < count {
            let logical = offset + at as u64;
            let chunk = logical / CHUNK as u64;
            let within = (logical % CHUNK as u64) as usize;
            let len = (count - at).min(CHUNK - within);
            let entry = read_entry(&self.map, chunk)?;
            decode(&self.payload, chunk, entry, &mut buf)?;
            dst[at..at + len].copy_from_slice(&buf[within..within + len]);
            at += len;
        }
        Ok(dst)
    }
    fn update(&self, ranges: Vec<(u64, usize)>, data: &[u8]) -> Result<()> {
        use std::collections::BTreeMap;
        let mut edits: BTreeMap<u64, Vec<(usize, usize, usize)>> = BTreeMap::new();
        let mut source = 0;
        for (offset, len) in ranges {
            ensure!(offset % 4096 == 0 && len % 4096 == 0);
            let mut n = 0;
            while n < len {
                let addr = offset + n as u64;
                let within = (addr % CHUNK as u64) as usize;
                let size = (CHUNK - within).min(len - n);
                edits
                    .entry(addr / CHUNK as u64)
                    .or_default()
                    .push((within, source + n, size));
                n += size;
            }
            source += len;
        }
        ensure!(source == data.len());
        let lock_file = OpenOptions::new().read(true).write(true).open(&self.path)?;
        let _lock = Lock::acquire(&lock_file, true)?;
        let mut buf = vec![0; CHUNK];
        let mut compressed = vec![0; CHUNK];
        for (chunk, edits) in edits {
            let old = read_entry(&self.map, chunk)?;
            decode(&self.payload, chunk, old, &mut buf)?;
            let mut pages = old.pages;
            for (at, begin, len) in edits {
                buf[at..at + len].copy_from_slice(&data[begin..begin + len]);
                for page in at / 4096..(at + len) / 4096 {
                    pages |= 1u16 << page;
                }
            }
            let n = if self.lz4 {
                unsafe {
                    lz4_sys::LZ4_compress_default(
                        buf.as_ptr().cast(),
                        compressed.as_mut_ptr().cast(),
                        CHUNK as i32,
                        CHUNK as i32,
                    )
                }
            } else {
                0
            };
            let raw = n <= 0 || n as usize >= CHUNK;
            let bytes = if raw {
                buf.as_slice()
            } else {
                &compressed[..n as usize]
            };
            let slot = old.slot ^ 1;
            self.payload.write_all_at(bytes, position(chunk, slot))?;
            let new = Entry {
                len: bytes.len(),
                raw,
                slot,
                crc: crc32c::crc32c(&buf),
                pages,
            };
            self.map
                .write_all_at(&pack_entry(new), RECORD + chunk * RECORD)?;
            if old.len > 0 {
                let ok = unsafe {
                    libc::fallocate(
                        self.payload.as_raw_fd(),
                        libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                        position(chunk, old.slot) as i64,
                        CHUNK as i64,
                    )
                };
                if ok != 0 {
                    return Err(Error::last_os_error()).context("reclaim superseded extent");
                }
            }
        }
        Ok(())
    }
}
pub(crate) fn memory_upper_path(path: &Path) -> bool {
    path.file_name().is_some_and(|n| n == "upper.data")
        && path
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|n| n == "mem_overlaybd")
}

impl PackedUpper {
    pub fn exists(path: &Path) -> bool {
        path.with_extension("packed-map").is_file()
    }
    pub fn open(path: &Path, writer: bool) -> Result<Option<Self>> {
        Self::open_with_mode(
            path,
            writer,
            &std::env::var("AENV_RC1_MEMORY_STORE").unwrap_or_default(),
        )
    }
    fn open_with_mode(path: &Path, writer: bool, mode: &str) -> Result<Option<Self>> {
        if !memory_upper_path(path) {
            return Ok(None);
        }
        let map_path = path.with_extension("packed-map");
        let payload_path = path.with_extension("packed-data");
        if !Self::exists(path) {
            if !writer || (mode != "lz4" && mode != "raw-control") {
                return Ok(None);
            }
            use std::os::unix::fs::MetadataExt;
            ensure!(
                std::fs::metadata(path)?.blocks() * 512 <= HEADER_SIZE,
                "switching populated memory uppers would lose state"
            );
            let length = std::fs::metadata(path)?.len();
            ensure!(length >= HEADER_SIZE);
            let temp = map_path.with_extension("packed-map-new");
            let map = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&temp)?;
            let mut header = [0u8; 16];
            header[..8].copy_from_slice(MAGIC);
            header[8] = u8::from(mode == "lz4");
            map.write_all_at(&header, 0)?;
            map.set_len(RECORD + (length - HEADER_SIZE).div_ceil(CHUNK as u64) * RECORD)?;
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&payload_path)?;
            std::fs::rename(temp, &map_path)?;
        }
        let open = |p: &Path| OpenOptions::new().read(true).write(writer).open(p);
        let map = open(&map_path)?;
        let mut header = [0; 16];
        map.read_exact_at(&mut header, 0)?;
        ensure!(
            &header[..8] == MAGIC && header[8] <= 1,
            "invalid memory-upper map"
        );
        Ok(Some(Self {
            header: LocalFile::open_ro(path)?,
            store: Arc::new(Store {
                path: map_path,
                map,
                payload: open(&payload_path)?,
                lz4: header[8] != 0,
            }),
        }))
    }
    pub async fn write_ranges(&self, ranges: Vec<(u64, usize)>, data: Vec<u8>) -> Result<Vec<u8>> {
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || {
            let size: usize = ranges.iter().map(|r| r.1).sum();
            let valid = data.get(..size).context("short dirty-memory batch")?;
            store.update(ranges, valid)?;
            Ok(data)
        })
        .await?
    }
}
#[async_trait]
impl VirtualFile for PackedUpper {
    async fn size(&self) -> Result<u64> {
        self.header.size().await
    }
    async fn write_at(&self, _offset: u64, _buf: &[u8]) -> Result<usize> {
        bail!("packed memory upper is read-only to the virtual block device")
    }
    async fn read_at(&self, offset: u64, len: usize) -> Result<Bytes> {
        let size = self.header.size().await?;
        if offset >= size || len == 0 {
            return Ok(Bytes::new());
        }
        let len = len.min((size - offset) as usize);
        let prefix = if offset < HEADER_SIZE {
            len.min((HEADER_SIZE - offset) as usize)
        } else {
            0
        };
        let mut result = if prefix == 0 {
            Vec::new()
        } else {
            self.header.read_at(offset, prefix).await?.to_vec()
        };
        if prefix < len {
            let store = Arc::clone(&self.store);
            let logical = offset + prefix as u64 - HEADER_SIZE;
            let bytes =
                tokio::task::spawn_blocking(move || store.range(logical, len - prefix)).await??;
            result.extend(bytes);
        }
        Ok(Bytes::from(result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[tokio::test]
    async fn experimental_packed_upper_roundtrips_sparse_overwrites() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().join("mem_overlaybd");
        std::fs::create_dir(&dir)?;
        let path = dir.join("upper.data");
        let raw = File::create(&path)?;
        raw.set_len(HEADER_SIZE + 3 * CHUNK as u64)?;
        raw.write_all_at(&[0x36; 4096], 0)?;
        let mut expected = vec![0; 3 * CHUNK];
        let writer = PackedUpper::open_with_mode(&path, true, "lz4")?.unwrap();
        let mut state = 0x326d_u32;
        let random: Vec<u8> = (0..CHUNK)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect();
        writer
            .write_ranges(
                vec![(0, 4096), (CHUNK as u64, CHUNK)],
                [&[31; 4096][..], &random[..]].concat(),
            )
            .await?;
        expected[..4096].fill(31);
        expected[CHUNK..CHUNK * 2].copy_from_slice(&random);
        let reader = PackedUpper::open(&path, false)?.unwrap();
        assert_eq!(reader.read_at(0, 32).await?.as_ref(), &[0x36; 32]);
        assert_eq!(
            reader.read_at(HEADER_SIZE, expected.len()).await?.as_ref(),
            expected
        );
        writer
            .write_ranges(vec![(CHUNK as u64 - 4096, 8192)], vec![0x5a; 8192])
            .await?;
        expected[CHUNK - 4096..CHUNK + 4096].fill(0x5a);
        writer.write_ranges(vec![(0, 4096)], vec![0; 4096]).await?;
        expected[..4096].fill(0);
        drop(writer);
        let reopened = PackedUpper::open(&path, false)?.unwrap();
        assert_eq!(
            reopened
                .read_at(HEADER_SIZE + 97, expected.len())
                .await?
                .as_ref(),
            &expected[97..]
        );
        assert!(std::fs::metadata(&path)?.blocks() * 512 <= 4096);
        assert_eq!(reopened.read_at(reopened.size().await?, 1).await?.len(), 0);
        Ok(())
    }
}
