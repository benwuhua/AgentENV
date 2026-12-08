# RC1 template-delta benchmark

This branch contains the 4 KiB append-only memory upper selected by
`AENV_RC1_MEMORY_STORE=page-lz4`. The offline programs measure how much
smaller a dirty page can become when the immutable template page at the same
Firecracker image offset is available during encoding and decoding.

The lab build was made from `63736fb`. The public 4 KiB commit is
[`d3a87ab`](https://github.com/benwuhua/AgentENV/commit/d3a87ab02f5e99c5be02fe613d39820b48fc6f80).
Both have Git tree `ad22a504968e815f83893641048e435b1192a114` and parent
`4370343`. The server implementation is in
[page_upper.rs](../../../storage/overlaybd/src/page_upper.rs).

## Collect paired pages

`collect.py` samples 20 of the BoostKit SWE-bench replay templates with seed
20261208. It runs the first 32 shell commands of each trace in order and pauses
the sandbox after every command. At commands 1, 4, 8, 12, 20 and 32 it freezes
the vCPUs and asks Firecracker for its non-clearing dirty bitmap. It matches
the sandbox ID in MMDS before reading the reported virtual addresses. It
checks the parsed base layer against the template block device before the
first pause. The collector samples 150,000 dirty-page events across the
bitmaps using the smallest random ranks.

Run in the test service's mount and network namespaces with Python 3,
`requests`, permission to read the test VMs' dirty memory ranges, and the
existing benchmark study directory. The study directory supplies
`bench/artifacts/swe-bench/traces/`, `proof/rc-template-records.json`,
`h/snapshot-store/repository/managed-layers/`, `tip-bin/aenv`, `client-config/`
and the API key file `local.key`. Provide an output path with an existing
parent. The collector creates a new private directory for the paired guest
memory and event records.

```sh
python3 collect.py --study-dir "$STUDY_DIR" --api-unit "$API_UNIT" \
    --api-url "$API_URL" --output "$OUTPUT_DIR"
```

## Build and run

Use the two Rust sources in this directory with `lz4_flex` 0.14.2 and the C
source bundled with `lz4-sys` 1.11.1+lz4-1.10.0. Build in an empty scratch
directory on the target CPU. Set `BENCH_SRC` to this directory, `FLEX_SRC` to
the unpacked `lz4_flex` crate, and `LZ4_SRC` to the directory containing
`lz4.c` and `lz4.h`. The measured ARM64 build used rustc 1.99.1.

```sh
rustc --edition=2021 --crate-name lz4_flex --crate-type=rlib \
    -C opt-level=3 -C target-cpu=native --cfg 'feature="std"' \
    --cfg 'feature="alloc"' --cfg 'feature="safe-encode"' \
    --cfg 'feature="safe-decode"' --cfg 'feature="checked-decode"' \
    "$FLEX_SRC/src/lib.rs" -o liblz4_flex.rlib
cc -O3 -c "$LZ4_SRC/lz4.c" -o lz4.o
ar rcs libcandidate_lz4.a lz4.o
for program in bench strata; do
    rustc --edition=2021 -C opt-level=3 -C target-cpu=native -C strip=symbols \
        "$BENCH_SRC/$program.rs" --extern lz4_flex=liblz4_flex.rlib \
        -L native=. -l static=candidate_lz4 -o "$program"
done
taskset -c "$CPU" ./bench "$OUTPUT_DIR/corpus.bin" > benchmark.tsv
taskset -c "$CPU" ./strata "$OUTPUT_DIR/corpus.bin" > strata.csv
```

## Interpret the output

Each `corpus.bin` record is 8,216 bytes. Its little-endian header contains
the random rank (u64), template slot (u16), command number (u16), page index
(u32), base kind (u8), and seven padding bytes. The 4,096-byte dirty page and
4,096-byte base page follow. Base kinds 0, 1 and 2 denote a hole, a mapped
all-zero base and a nonzero base.

`bench.rs` times three passes and checks every decoded page against the input.
It compares plain LZ4, XOR + LZ4, an XBZRLE-style encoder, and external
dictionary LZ4. The native reference uses the same `LZ4_compress_default`
call and 3,840-byte limit as the 4 KiB candidate. A dirty zero page has no
payload. For nonzero bases each alternative competes with plain compression
and wins only if its payload is shorter. Equal sizes retain the plain encoding.

`TOTAL` rows start with the codec, page count, encoded bytes, plain bytes,
plain RAW count, rescued RAW count and eligible plain bytes. Next are mean
and P95 encode and decode times in microseconds, followed by encoding counts
and diagnostics. `strata.rs` breaks down the two XOR comparisons by template
and command. The byte totals count encoded page payloads. CPU timings assume
the paired base is already in memory.
