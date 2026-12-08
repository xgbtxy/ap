# Continuous Fuzzing Targets (`cargo-fuzz`)

Isolated `libFuzzer` harness targeting `ap-sieve` log compression and `ap-atlas` multi-language AST extraction parsers against untrusted inputs.

Excluded from the root Cargo workspace so standard builds keep zero extra dependencies.

## Usage (Nightly Rust)

```bash
cargo +nightly install cargo-fuzz
cargo +nightly fuzz run fuzz_sieve_and_atlas -- -max_total_time=60
```
