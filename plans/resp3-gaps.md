# RESP3 Gap Analysis & Implementation Plan

## Context

`tiny-resp3` is a `no_std`, zero-copy RESP3 decoder. It correctly handles all 10 *simple* RESP3 types. However the RESP3 spec also mandates five aggregate types, streaming protocols, and specific validation rules that are entirely absent. This plan focuses on a **no-allocation** approach throughout — no `Vec`, no heap. The `alloc` feature stub in `Cargo.toml` is out of scope.

---

## Gap Inventory

| # | Gap | Size | Status |
|---|-----|------|--------|
| 1 | Aggregate types: Array, Map, Set, Attribute, Push | Large | Missing |
| 2 | Streaming: streamed strings + streamed aggregates + End type | Large | Missing |
| 3 | Encoding / serialization | Large | Missing |
| 4 | Double validation (reject exponential, reject leading `.`) | Small | Buggy |
| 5 | RESP2 null compatibility (`$-1`, `*-1`) | Small | Missing |
| 6 | `inf` / `-inf` double parsing | Tiny | Works already |

---

## Type design for alloc path

### Two separate types, not one type with two lifetimes

`Value<'a>` stays clean with a single lifetime — it handles all streaming and non-aggregate parsing. A separate `Tree<'a, 'bump>` type covers the recursive owned case and only introduces `'bump` on the variants that actually hold arena-allocated memory:

```rust
// No-alloc path — single lifetime, unchanged by alloc feature
pub enum Value<'a> { /* all current + aggregate header variants */ }

// Alloc path — recursive owned type
#[cfg(feature = "alloc")]
pub enum Tree<'a, 'bump> {
    Leaf(Value<'a>),                                         // all scalars + headers
    Array(&'bump [Tree<'a, 'bump>]),
    Map(&'bump [(Tree<'a, 'bump>, Tree<'a, 'bump>)]),
    Set(&'bump [Tree<'a, 'bump>]),
    Attribute {
        attribs: &'bump [(Tree<'a, 'bump>, Tree<'a, 'bump>)],
        inner:   &'bump Tree<'a, 'bump>,
    },
    Push(&'bump [Tree<'a, 'bump>]),
}
```

`'bump` appears **only** on variants that hold arena-allocated slices. `Tree::Leaf` carries both lifetimes at the type-parameter level but stores no `'bump`-borrowed data — it does not infect scalars in practice.

### Caller API

```rust
// No-alloc: streaming, header-only aggregates
impl<'a> Value<'a> {
    pub fn decode(src: &'a [u8]) -> Result<(Self, usize), Resp3Error>;
}

// Alloc: fully resolved tree, handles nesting transparently
#[cfg(feature = "alloc")]
pub fn decode_tree<'a, 'bump>(
    src: &'a [u8],
    bump: &'bump Bump,
    max_depth: usize,
) -> Result<(Tree<'a, 'bump>, usize), Resp3Error>;
```

### Why the caller never needs to pre-inspect the stream

`decode_tree` calls `Value::decode` internally on each element and branches on what comes back — aggregate header → recurse, scalar → `Tree::Leaf`. Both cases are handled uniformly:

```rust
fn decode_tree<'a, 'bump>(src, bump, depth) {
    let (value, consumed) = Value::decode(src)?;
    match value {
        Value::Array { data, len } => {
            // depth guard, arena-alloc slice, recurse len times
        }
        scalar => Ok((Tree::Leaf(scalar), consumed)),
    }
}
```

The caller always calls `decode_tree` on the alloc path regardless of what the wire contains. The choice of API is about **what you want out**, not **what the stream contains**:

| Goal | Call |
|------|------|
| Process one frame at a time, handle nesting yourself | `Value::decode` + `AggregateIter` |
| Fully resolved tree, library handles nesting | `decode_tree` |

### Bounded memory on the alloc path

- `max_depth` guards against stack overflow from deeply nested structures.
- The arena size caps total allocation. Both violations return a new error variant rather than panicking or allocating unboundedly.

```rust
pub enum Resp3Error {
    Incomplete,
    InvalidProtocol(&'static str),
    DepthLimitExceeded,   // new
    ArenaFull,            // new
}
```

### Arena allocator: roll our own

External crates were evaluated and rejected:

| Crate | Problem |
|---|---|
| `bumpalo` | requires global allocator, grows dynamically, can't be bounded |
| `bump-into` | no global allocator needed, but low maintenance signal (Codeberg, few downloads) |
| `fixed-bump` | requires `alloc` crate, GPL-3.0 license (incompatible with MIT) |
| `typed-arena` | single type only, grows dynamically, requires `alloc` |

**Decision: implement `BumpArena<'mem>` in `src/arena.rs`.** It is ~50 lines, zero dependencies, MIT, no `alloc` crate needed, and fits the API exactly.

```rust
/// Bump allocator over a caller-provided byte slice.
/// Memory is never freed individually; drop the arena to reclaim everything.
pub struct BumpArena<'mem> {
    buf: &'mem mut [u8],
    offset: usize,
}

impl<'mem> BumpArena<'mem> {
    pub fn new(buf: &'mem mut [u8]) -> Self {
        Self { buf, offset: 0 }
    }

    /// Allocate space for `len` values of type `T`, initialised by `f`.
    /// Returns `Err(Resp3Error::ArenaFull)` if capacity is exhausted.
    pub fn alloc_slice_with<T>(
        &mut self,
        len: usize,
        f: impl FnMut(usize) -> T,
    ) -> Result<&'mem mut [T], Resp3Error>;
}
```

Key implementation notes:
- Align `self.offset` to `align_of::<T>()` before each allocation.
- Check remaining capacity before writing — return `ArenaFull` rather than panicking.
- Use `core::ptr` writes to initialise slots; no `Default` bound required.
- The `'mem` lifetime ties returned slices to the original buffer, not the arena struct, so multiple slices can coexist after the arena is dropped.

The caller provides the backing buffer however they like — stack array, static, or heap — keeping the library independent of any allocator:

```rust
let mut backing = [0u8; 4096];
let mut arena = BumpArena::new(&mut backing);
let tree = decode_tree(src, &mut arena, 8)?;
```

### New file
- `src/arena.rs` — `BumpArena` implementation, exported from `lib.rs` under `#[cfg(feature = "alloc")]`

---

## Sub-plan 1 — Aggregate Types (Array, Map, Set, Attribute, Push)

### What the spec requires

| Sigil | Type | Description |
|-------|------|-------------|
| `*N` | Array | ordered sequence of N elements |
| `%N` | Map | N key-value pairs (2N total elements) |
| `~N` | Set | unordered N elements |
| `\|N` | Attribute | auxiliary Map preceding a real reply |
| `>N` | Push | out-of-band Array |

### No-alloc design: header-only decode + public iterator

`Value::decode` returns a *header* variant that exposes the element count and a sub-slice pointing at the first element. The caller iterates manually using a public `AggregateIter`.

**New `Value` variants:**

```rust
Array     { data: &'a [u8], len: usize },   // *N  — len = element count
Map       { data: &'a [u8], len: usize },   // %N  — len = pair count; iterate 2×len items
Set       { data: &'a [u8], len: usize },   // ~N
Attribute { data: &'a [u8], len: usize },   // |N
Push      { data: &'a [u8], len: usize },   // >N
```

`data` is the slice starting immediately after the header `\r\n` and extending to the end of `src`. `consumed` covers **only the header** (`sigil + digits + CRLF`).

The caller is responsible for decoding `len` (or `2×len` for Map/Attribute) further elements from `data` using repeated `Value::decode` calls.

**Public iterator:**

```rust
pub struct AggregateIter<'a> {
    buf: &'a [u8],
    remaining: usize,
}

impl<'a> AggregateIter<'a> {
    pub fn new(data: &'a [u8], count: usize) -> Self { ... }
}

impl<'a> Iterator for AggregateIter<'a> {
    type Item = Result<(Value<'a>, usize), Resp3Error>;
    fn next(&mut self) -> Option<Self::Item> { ... }
}
```

Each `next()` calls `Value::decode(self.buf)`, advances `self.buf` by `consumed`, decrements `remaining`. Returns `None` when `remaining == 0`.

### Implementation steps

1. `src/types.rs`: add the five aggregate variants to `Value`.
2. Add `fn parse_aggregate_header(src: &[u8]) -> Result<(usize, usize), Resp3Error>` — finds the `\r\n`, parses count as `usize`, returns `(count, header_consumed)`.
3. In `Value::decode` add match arms `b'*'`, `b'%'`, `b'~'`, `b'|'`, `b'>'` each calling `parse_aggregate_header` and returning the appropriate variant.
4. Add `pub struct AggregateIter` + `impl Iterator` in `src/types.rs` (or a new `src/iter.rs`).
5. Tests: array of integers, nested array, map (iterate 2× len), set, push.
6. `build.rs`: add bench cases for flat arrays.

### Files to modify
- `src/types.rs`
- `src/lib.rs` (export `AggregateIter`)
- `build.rs`

---

## Sub-plan 2 — Streaming Support

### What the spec requires

**Streamed strings** (`$?`):
```
$?<CR><LF>
;<chunk_len><CR><LF><bytes><CR><LF>
...
;0<CR><LF>
```

**Streamed aggregates** (`*?`, `~?`, `%?`): same sigil but `?` instead of a count; terminated by End type.

**End type**: `.<CR><LF>` — signals end of a streamed aggregate.

**Chunk** (`;<N>\r\n<bytes>\r\n`): individual piece of a streamed string.

### No-alloc design: surface new frame types, let caller reassemble

No reassembly happens inside the library. The caller accumulates chunks into its own buffer (a stack array, a ring buffer, etc.).

**New `Value` variants:**

```rust
StreamedString,          // $?\r\n header
Chunk(&'a [u8]),         // ;<N>\r\n<bytes>\r\n — one piece
EndOfStream,             // .\r\n
StreamedArray,           // *?\r\n header
StreamedMap,             // %?\r\n header
StreamedSet,             // ~?\r\n header
```

### Parsing strategy

- `b'$'` arm: after `find_line(&src[1..])`, if `len_line == b"?"` → return `(Value::StreamedString, 3)`.
- `b';'` arm: reuse `parse_bulk` logic (length prefix + data + trailing CRLF) → `Value::Chunk(data)`.
- `b'.'` arm: check `src.len() >= 3` and `src[1..3] == b"\r\n"` → `(Value::EndOfStream, 3)`.
- `b'*'`, `b'~'`, `b'%'` arms: if count line is `b"?"` → return the matching `Streamed*` variant with `consumed = header_len`.

### Files to modify
- `src/types.rs` (new variants + decode arms)

---

## Sub-plan 3 — Encoding / Serialization

### Design

Add `src/encode.rs`. Define a minimal `Write` trait so encoding works with any byte sink (stack buffer, UART register, etc.) without heap allocation.

```rust
pub trait Write {
    type Error;
    fn write_all(&mut self, buf: &[u8]) -> Result<(), Self::Error>;
}

pub fn encode<W: Write>(value: &Value<'_>, w: &mut W) -> Result<(), W::Error>;
```

Under `std` feature, blanket-impl `Write` for any `std::io::Write`.

**Per-type encoding (all simple, no alloc):**

| Value | Wire |
|-------|------|
| `SimpleString(s)` | `+{s}\r\n` |
| `SimpleError(s)` | `-{s}\r\n` |
| `Integer(n)` | `:{n}\r\n` — format integer into a small stack buffer |
| `Null` | `_\r\n` |
| `Boolean(true/false)` | `#t\r\n` / `#f\r\n` |
| `Double(f)` | `,{f}\r\n` — special-case `INFINITY`→`inf`, `NEG_INFINITY`→`-inf` |
| `BigNumber(b)` | `({b}\r\n` |
| `BulkString(b)` | `${len}\r\n{b}\r\n` |
| `BulkError(b)` | `!{len}\r\n{b}\r\n` |
| `VerbatimString{enc,data}` | `={enc_len+1+data_len}\r\n{enc}:{data}\r\n` |
| `Chunk(b)` | `;{len}\r\n{b}\r\n` |
| `EndOfStream` | `.\r\n` |
| `StreamedString` | `$?\r\n` |
| `StreamedArray` | `*?\r\n` |
| `StreamedMap` | `%?\r\n` |
| `StreamedSet` | `~?\r\n` |
| `Array{data,len}` | encode header `*{len}\r\n`; caller encodes elements separately |
| *(same for Map, Set, Attribute, Push)* | |

Integer formatting without `alloc`: write decimal digits into a `[u8; 20]` stack buffer via a small `write_usize` / `write_i64` helper.

### New files/modules
- `src/encode.rs` (new)
- `src/lib.rs` — `pub mod encode`

---

## Sub-plan 4 — Double Validation (small)

### Gaps

The spec explicitly forbids:
- Exponential notation: `1e5`, `3.14E2` → **invalid**
- Leading `.`: `.5` → **invalid**

`inf` and `-inf` are **valid** and already parse correctly via Rust's `f64::parse`.

### Fix in `src/types.rs`, `b','` arm

```rust
fn validate_double_bytes(s: &str) -> Result<(), Resp3Error> {
    if s == "inf" || s == "-inf" {
        return Ok(());
    }
    if s.bytes().any(|b| b == b'e' || b == b'E') {
        return Err(Resp3Error::InvalidProtocol("exponential notation not allowed in double"));
    }
    if s.starts_with('.') || s.starts_with("-.") {
        return Err(Resp3Error::InvalidProtocol("double must not start with '.'"));
    }
    Ok(())
}
```

Call `validate_double_bytes(s)?` before `s.parse::<f64>()`.

---

## Sub-plan 5 — RESP2 Null Compatibility (small)

### Gap

`$-1\r\n` (null bulk) and `*-1\r\n` (null array) from RESP2 clients/servers currently return `InvalidProtocol` because `parse_len` fails on `-1`.

### Fix in `src/types.rs`

In the `b'$'` arm, peek at the length line before calling `parse_bulk`:

```rust
b'$' => {
    let len_line = find_line(&src[1..])?;
    if len_line == b"-1" {
        // consumed: 1 (sigil) + 2 ("-1") + 2 (CRLF) = 5
        return Ok((Value::Null, 5));
    }
    let (data, consumed) = parse_bulk(src)?;
    Ok((Value::BulkString(data), consumed))
}
```

Add an identical check in the `b'*'` arm once arrays are implemented.

---

## Recommended implementation order

1. **Sub-plan 4** (double validation) — 10-line fix, zero risk, makes parser spec-compliant immediately.
2. **Sub-plan 5** (RESP2 nulls) — small fix, high interop value.
3. **Sub-plan 1** (aggregate types) — core feature, unblocks real-world use.
4. **Sub-plan 2** (streaming) — builds on aggregate iterator pattern.
5. **Sub-plan 3** (encoding) — last, since it benefits from having all `Value` variants defined.

---

## Verification

After each sub-plan:

1. `cargo test` — all existing tests pass + new tests for the sub-plan.
2. `cargo build` with no features — confirms `no_std` / no-alloc compiles.
3. `cargo bench --bench decode` — no throughput regression.
4. For encoding (sub-plan 3): round-trip test — encode a value, decode the output, assert equality.
5. For streaming (sub-plan 2): feed a chunked buffer **one byte at a time** and verify `Incomplete` is returned at every boundary except the last.

### Critical files
- `src/types.rs` — all parsing logic and `Value` enum
- `src/error.rs` — error types
- `src/lib.rs` — module declarations
- `build.rs` — bench case generation
