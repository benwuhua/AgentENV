use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{ensure, Context, Result};
use overlaybd::backend::local::LocalFile;
use overlaybd::config::{load_image_config, UpperMode};
use overlaybd::index::ReadOnlyIndex;
use overlaybd::index_file::{open_file_index, open_file_rw};
use serde::Serialize;

use crate::layer::LayerChain;

const SECTOR_SIZE: u64 = 512;
const PAGE_SIZE: u64 = 4096;

#[derive(Serialize)]
struct MappingPlan<'a> {
    fallback: &'a Path,
    files: Vec<PathBuf>,
    ranges: Vec<MappingRange>,
}

#[derive(Serialize)]
struct MappingRange {
    start: u64,
    length: u64,
    offset: u64,
    file: usize,
}

pub(super) async fn prepare(
    image_path: &Path,
    layers: &LayerChain,
    fallback: &Path,
    work_dir: &Path,
    size: u64,
) -> Result<Option<PathBuf>> {
    if !size.is_multiple_of(PAGE_SIZE) || unsafe { libc::sysconf(libc::_SC_PAGESIZE) } != 4096 {
        return Ok(None);
    }
    let image = load_image_config(image_path)?;
    let mut indexes = Vec::new();
    let mut files = Vec::new();
    let mut sizes = Vec::new();
    if !image.upper.data.is_empty() {
        if image.upper.mode != Some(UpperMode::Sparse) || image.upper.index.is_empty() {
            return Ok(None);
        }
        let upper = PathBuf::from(&image.upper.data);
        let index = LocalFile::open_ro(&image.upper.index)?;
        ensure!(upper.is_absolute(), "relative memory upper path");
        let file = LocalFile::open_ro(&upper)?;
        let len = tokio::fs::metadata(&upper).await?.len();
        let layer = open_file_rw(Arc::new(file), Some(Arc::new(index))).await?;
        let mappings = layer.index().read().await.upper.dump();
        indexes.push(ReadOnlyIndex::new(mappings));
        files.push(upper);
        sizes.push(len);
    }

    for layer in layers.layers.iter().rev().take(255 - indexes.len()) {
        let Some(path) = layer.path().filter(|path| path.is_absolute()) else { break };
        let Ok(file) = LocalFile::open_ro(path) else { break };
        // Stop at the first compressed, remote, or unsupported layer because
        // its visible pages can mask extents from any layer below it.
        let Ok(index) = open_file_index(Arc::new(file)).await else { break };
        let len = tokio::fs::metadata(path).await?.len();
        indexes.push(index);
        files.push(path.to_path_buf());
        sizes.push(len);
    }

    let indexes = indexes.iter().collect::<Vec<_>>();
    let merged = ReadOnlyIndex::merge(&indexes);
    let mut ranges: Vec<MappingRange> = Vec::new();
    for mapping in merged.mappings() {
        if mapping.zeroed || !mapping.has_physical_range() {
            continue;
        }
        let start = mapping.offset() * SECTOR_SIZE;
        let end = (mapping.end() * SECTOR_SIZE).min(size);
        let offset = mapping.moffset * SECTOR_SIZE;
        if start >= end || start % PAGE_SIZE != offset % PAGE_SIZE {
            continue;
        }
        let aligned_start = start.div_ceil(PAGE_SIZE) * PAGE_SIZE;
        let aligned_end = end / PAGE_SIZE * PAGE_SIZE;
        if aligned_start >= aligned_end {
            continue;
        }
        let length = aligned_end - aligned_start;
        let offset = offset + (aligned_start - start);
        let file = usize::from(mapping.tag);
        ensure!(offset + length <= sizes[file], "direct map extent past EOF");
        if let Some(last) = ranges.last_mut() {
            if last.file == file && last.start + last.length == aligned_start
                && last.offset + last.length == offset
            {
                last.length += length;
                continue;
            }
        }
        ranges.push(MappingRange { start: aligned_start, length, offset, file });
    }
    if ranges.is_empty() {
        return Ok(None);
    }
    let mapped_bytes: u64 = ranges.iter().map(|range| range.length).sum();
    let path = work_dir.join("experiment.direct-map.json");
    let plan = MappingPlan { fallback, files, ranges };
    tokio::fs::write(&path, serde_json::to_vec(&plan)?)
        .await
        .context("write experiment direct memory map")?;
    tracing::info!(mapped_bytes, memory_bytes = size, extents = plan.ranges.len(), "direct memory experiment plan");
    Ok(Some(path))
}
