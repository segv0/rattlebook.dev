# pe-parser: a panic-free PE/COFF parser for the Rattle Rust dialect

Part of Rattlebook's "Rattle for Reverse Engineering" lab. Full write-up: https://rattlebook.dev/reverse-engineering/pe-lab

Rattlebook is an unofficial community guide and is not affiliated with Anthropic.

## Status

| Step | Status |
|---|---|
| Builds and passes tests with rustc (edition 2024), with overflow checks on | ✅ |
| Matches `pefile` on 167 real Windows binaries (55 x86, 63 x86-64, 49 ARM64): headers, data directories, sections, and all 24,399 imported functions from 1,230 import entries | ✅ |
| 500,000 mutations of two handmade files, 140,000 of real ones, and every truncation of the handmade ones: no panics | ✅ |
| Builds with Rattle (Rust dialect), proving that `peinfo` has no undefined behavior on any input | ✅ no source changes, no axioms printed (29 December 2026, Rattle commit `3237c14`) |
| `#[never_panics]` / `#[total]` contracts | ⏳ planned; until then "never panics" is tested, not proven |
| Functional contract against a reference spec | ⏳ planned |

## Run

```bash
cargo test --release
cargo run --release -- program.exe
```

The tests build their own PE files. To mutate real ones too, name a folder that holds nothing but `.exe`, `.dll` and `.pyd` files:

```bash
PE_CORPUS=/path/to/folder cargo test --release -- --nocapture
```

To compare with [pefile](https://github.com/erocarrera/pefile):

```bash
pip install pefile
cargo build --release
python3 tools/compare_pefile.py target/release/peinfo /path/to/folder
```

## Design rules

No `unsafe`, `union`, `static mut`, procedural macros or dependencies. Every read is bounds-checked through `Reader`, all offset arithmetic on file values is checked, and every loop has a fixed upper bound, so malformed input returns `Err` instead of panicking.

Not supported: delay-loaded and bound imports, exports, relocations, resources, .NET metadata, certificates, the Rich header, and COFF object files.
