use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{ensure, Context, Result};
use overlaybd::backend::local::LocalFile;
use overlaybd::config::{load_image_config, UpperMode};
use overlaybd::index::ReadOnlyIndex;
use overlaybd::index_file::{open_file_index, open_file_rw};
use overlaybd::page_upper::PageUpper;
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
    let mut upper_on_fallback = false;
    if !image.upper.data.is_empty() {
        if image.upper.mode != Some(UpperMode::Sparse) || image.upper.index.is_empty() {
            return Ok(None);
        }
        let upper = PathBuf::from(&image.upper.data);
        let index = LocalFile::open_ro(&image.upper.index)?;
        ensure!(upper.is_absolute(), "relative memory upper path");
        let file = LocalFile::open_ro(&upper)?;
        let layer = open_file_rw(Arc::new(file), Some(Arc::new(index))).await?;
        let mappings = layer.index().read().await.upper.dump();
        // Both uppers shadow lower GPA ranges. The page-lz4 payload can only
        // be read through the fallback device; upper.data is its sparse header.
        indexes.push(ReadOnlyIndex::new(mappings));
        upper_on_fallback = PageUpper::exists(&upper);
        if !upper_on_fallback {
            sizes.push(tokio::fs::metadata(&upper).await?.len());
            files.push(upper);
        }
    }

    for layer in layers.layers.iter().rev().take(255 - indexes.len()) {
        let Some(path) = layer.path().filter(|path| path.is_absolute()) else {
            break;
        };
        let Ok(file) = LocalFile::open_ro(path) else {
            break;
        };
        // Stop at the first compressed, remote, or unsupported layer because
        // its visible pages can mask extents from any layer below it.
        let Ok(index) = open_file_index(Arc::new(file)).await else {
            break;
        };
        let len = tokio::fs::metadata(path).await?.len();
        indexes.push(index);
        files.push(path.to_path_buf());
        sizes.push(len);
    }

    let indexes = indexes.iter().collect::<Vec<_>>();
    let merged = ReadOnlyIndex::merge(&indexes);
    let ranges = direct_ranges(&merged, &sizes, upper_on_fallback, size)?;
    if ranges.is_empty() {
        return Ok(None);
    }
    let mapped_bytes: u64 = ranges.iter().map(|range| range.length).sum();
    let path = work_dir.join("experiment.direct-map.json");
    let plan = MappingPlan {
        fallback,
        files,
        ranges,
    };
    tokio::fs::write(&path, serde_json::to_vec(&plan)?)
        .await
        .context("write experiment direct memory map")?;
    tracing::info!(
        mapped_bytes,
        memory_bytes = size,
        extents = plan.ranges.len(),
        "direct memory experiment plan"
    );
    Ok(Some(path))
}

fn direct_ranges(
    merged: &ReadOnlyIndex,
    sizes: &[u64],
    upper_on_fallback: bool,
    size: u64,
) -> Result<Vec<MappingRange>> {
    let mut ranges: Vec<MappingRange> = Vec::new();
    for mapping in merged.mappings() {
        let Some(file) = usize::from(mapping.tag).checked_sub(usize::from(upper_on_fallback))
        else {
            continue;
        };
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
        ensure!(offset + length <= sizes[file], "direct map extent past EOF");
        if let Some(last) = ranges.last_mut() {
            if last.file == file
                && last.start + last.length == aligned_start
                && last.offset + last.length == offset
            {
                last.length += length;
                continue;
            }
        }
        ranges.push(MappingRange {
            start: aligned_start,
            length,
            offset,
            file,
        });
    }
    Ok(ranges)
}

#[cfg(test)]
mod tests {
    use super::*;
    use overlaybd::index::SegmentMapping;

    #[test]
    fn packed_upper_masks_lower_pages_and_remaps_both_lower_file_tags() -> Result<()> {
        // Each page spans eight sectors. A single dirty sector also excludes
        // its whole page from mmap, as does an explicit zero in the upper.
        let upper = ReadOnlyIndex::new(vec![
            SegmentMapping::new(8, 8, 80, false, 0),
            SegmentMapping::new(25, 1, 25, false, 0),
            SegmentMapping::new(32, 8, 32, true, 0),
        ]);
        let middle = ReadOnlyIndex::new(vec![SegmentMapping::new(16, 8, 8, false, 0)]);
        let base = ReadOnlyIndex::new(vec![SegmentMapping::new(0, 48, 0, false, 0)]);
        let merged = ReadOnlyIndex::merge(&[&upper, &middle, &base]);
        let tuples = |ranges: Vec<MappingRange>| {
            ranges
                .into_iter()
                .map(|r| (r.start, r.length, r.offset, r.file))
                .collect::<Vec<_>>()
        };
        let p = PAGE_SIZE;
        assert_eq!(
            tuples(direct_ranges(&merged, &[2 * p, 6 * p], true, 6 * p)?),
            vec![(0, p, 0, 1), (2 * p, p, p, 0), (5 * p, p, 5 * p, 1)]
        );
        assert_eq!(
            tuples(direct_ranges(
                &merged,
                &[11 * p, 2 * p, 6 * p],
                false,
                6 * p
            )?),
            vec![
                (0, p, 0, 2),
                (p, p, 10 * p, 0),
                (2 * p, p, p, 1),
                (5 * p, p, 5 * p, 2)
            ]
        );
        let covered = ReadOnlyIndex::merge(&[&base, &base]);
        assert!(direct_ranges(&covered, &[6 * p], true, 6 * p)?.is_empty());
        Ok(())
    }
}
