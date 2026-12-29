# elf-parser: a panic-free ELF64 parser for the Rattle Rust dialect

Part of Rattlebook's "Rattle for Reverse Engineering" lab. Full write-up: https://rattlebook.dev/reverse-engineering/elf-lab

## Status

| Step | Status |
|---|---|
| Builds and passes tests with rustc (edition 2024) | ✅ |
| Matches `readelf` on 2,668 system binaries and libraries (entry point, segment count, section count, section names) | ✅ |
| 200,000 mutated inputs + every truncation of a real binary: no panics | ✅ |
| Builds with Rattle (Rust dialect, memory-safety proofs) | ⏳ not yet tried (needs the Rattle compiler, which takes 32 GiB RAM to build from source); Bazel analysis passes |
| `#[never_panics]` / `#[total]` contracts | ⏳ planned |
| Functional contract against a reference spec | ⏳ planned |

## Run

```bash
cargo test --release
cargo run --release -- /bin/ls
```

## Design rules

No `unsafe`, `union`, `static mut`, procedural macros or dependencies. Every read is bounds-checked through `Reader`, and all offset arithmetic is checked, so malformed input returns `Err` instead of panicking. These rules keep the code inside the subset Rattle's Rust dialect documents.

Only ELF64 little-endian is supported. Not supported yet: 32-bit and big-endian files, extended section numbering (`e_shnum == 0`), symbols, relocations, dynamic sections.
