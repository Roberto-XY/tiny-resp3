# Plan: Optimize CRLF termination search in `find_line`

## Context

The RESP3 no_std zero-copy parser (`src/types.rs`) searches for `\r\n` terminators using `buf.windows(2).position(|w| w == b"\r\n")`. This is called ~6 times per decode path (simple string, simple error, integer, double, big number, plus bulk frame length). The `windows(2)` approach does a 2-byte comparison per step, which is harder for LLVM to auto-vectorize than a single-byte scan. The goal is to replace this with a faster approach while keeping the `no_std` / zero-allocation / zero-copy invariants.

---

## Recommended approach: two-tier `\n`-first search

### Why `\n`-first?

- `\n` is unambiguous as a line terminator in RESP3 (never appears in payload of simple types or length fields)
- A single-byte scan gives LLVM a canonical "find first occurrence of byte" loop it can reliably auto-vectorize
- After finding `\n` at index `pos`, one scalar check `buf[pos - 1] == b'\r'` confirms the terminator
- This is strictly better than `windows(2)` at zero cost

### Why two tiers?

- Embedded targets (thumbv7em etc.) need zero extra dependencies and get the improved scalar loop
- Server/desktop targets opt into `features = ["simd"]` and get `memchr`'s SIMD-accelerated single-byte search (SSE2/AVX2/NEON/wasm32) — the same implementation used inside the Rust standard library

---

## Changes

### `Cargo.toml`

Add optional `memchr` dependency and `simd` feature:

```toml
[features]
default = []
alloc = []
std = ["alloc"]
simd = ["dep:memchr"]

[dependencies]
memchr = { version = "2", default-features = false, optional = true }
```

`default-features = false` keeps `memchr` `no_std`-compatible. Its SIMD paths activate via `cfg(target_arch)` inside `memchr` itself, not via `std`.

### `src/types.rs`

Replace `find_line` (lines 22-27) with:

```rust
fn find_line(buf: &[u8]) -> Result<&[u8], Resp3Error> {
    let pos = find_newline(buf).ok_or(Resp3Error::Incomplete)?;
    if pos == 0 || buf[pos - 1] != b'\r' {
        return Err(Resp3Error::InvalidProtocol("missing \\r before \\n"));
    }
    Ok(&buf[..pos - 1])
}

#[cfg(feature = "simd")]
#[inline]
fn find_newline(buf: &[u8]) -> Option<usize> {
    memchr::memchr(b'\n', buf)
}

#[cfg(not(feature = "simd"))]
#[inline]
fn find_newline(buf: &[u8]) -> Option<usize> {
    buf.iter().position(|&b| b == b'\n')
}
```

**Return value invariant unchanged**: callers receive `&buf[..pos - 1]` where `pos - 1` equals the old `\r` position, so `line.len()` and all `line.len() + 3` consumed-byte calculations remain correct.

**No changes needed** to `parse_bulk`'s trailing CRLF check at line 56 — that's already a direct two-byte comparison on a known-length window.

---

## Why not `memmem::find(b"\r\n")`?

`memchr::memmem::find` does SIMD two-byte pattern search, but it's slightly more work than `memchr(b'\n')` + one scalar check because it must maintain sliding-match state. The single-byte approach is preferred for this use case.

---

## Critical files

- `Cargo.toml` — add `simd` feature + optional `memchr` dep
- `src/types.rs:22-27` — replace `find_line`, add `find_newline` helper

---

## Verification

```bash
# Run existing test suite (scalar path)
cargo test

# Run with memchr SIMD enabled
cargo test --features simd

# Verify no_std compilation still works (requires target installed)
cargo build --target thumbv7em-none-eabihf --no-default-features

# Optional: benchmark
# Add criterion to [dev-dependencies] + [[bench]] in Cargo.toml, then:
cargo bench
cargo bench --features simd
```

All 14 existing tests should pass unchanged. The only behavioral difference is that a bare `\n` without a preceding `\r` now returns `InvalidProtocol` instead of `Incomplete` — strictly more correct, and no existing test exercises that path.
