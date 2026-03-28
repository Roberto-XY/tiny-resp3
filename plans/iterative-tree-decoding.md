# Plan: Iterative Tree Decoding with Reusable WorkStack

## Goals

- Replace recursive `decode_tree_inner` / `decode_children` / `decode_pairs` with a
  single iterative loop using an explicit work stack.
- Eliminate call-stack depth as a safety concern.
- Expose a **reusable `WorkStack`** type so callers can amortise stack setup cost
  across many `decode_tree` calls (particularly valuable for the `alloc` path
  where this avoids repeated heap allocation).
- Preserve the `Tree` enum, all lifetimes, and zero-copy semantics unchanged.
- Keep `max_depth` as a runtime resource-policy limit.

---

## 1. Cargo.toml / lib.rs: Wire Up `extern crate alloc`

The `alloc` feature currently exists but does **not** pull in the standard `alloc`
crate. Add the declaration:

```rust
// lib.rs
#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
```

The `std` feature already implies `alloc` (`std = ["alloc"]`), so `std` users get
`Vec` automatically. No changes to `Cargo.toml` are needed.

---

## 2. WorkFrame Enum

Three variants cover all RESP3 aggregate types.

```rust
enum WorkFrame<'src, 'bump> {
    /// Array / Set / Push — collect `slots.len()` sequential children.
    FillChildren {
        kind: ChildKind,
        slots: &'bump mut [MaybeUninit<Tree<'src, 'bump>>],
        filled: usize,
    },

    /// Map pairs phase  OR  Attribute pairs phase.
    /// `pending_key = None`  → next child is a key.
    /// `pending_key = Some`  → next child is the value for that key.
    FillPairs {
        kind: PairKind,
        slots: &'bump mut [MaybeUninit<(Tree<'src, 'bump>, Tree<'src, 'bump>)>],
        filled: usize,
        pending_key: Option<Tree<'src, 'bump>>,
    },

    /// Attribute inner-reply phase.
    /// Pushed *below* FillPairs{kind:AttrPairs} so it is exposed when pairs are done.
    FillAttrInner {
        attribs: &'bump [(Tree<'src, 'bump>, Tree<'src, 'bump>)], // patched after pairs complete
        inner_slot: &'bump mut MaybeUninit<Tree<'src, 'bump>>,
    },
}

enum ChildKind { Array, Set, Push }
enum PairKind  { Map, AttrPairs }
```

---

## 3. WorkStack: Reusable, No Lifetime Parameters

The key design challenge is that `WorkFrame<'src, 'bump>` carries per-call lifetimes,
but `WorkStack` must be constructed once and reused across many calls (each with
different `'src` / `'bump`). Between calls the stack is always empty, so no live
references remain. The solution is lifetime erasure via raw pointer casts.

```rust
/// Reusable scratch space for [`decode_tree`].
///
/// Construct once, pass to every `decode_tree` call.  The stack is always
/// empty on entry and exit — live frame data never escapes the call.
///
/// With the `alloc` feature: backed by a `Vec`; capacity is retained across
/// calls so no heap allocation occurs after the first (or after `reserve`).
/// Without `alloc`: backed by a fixed inline array of `MAX_DEPTH` frames.
pub struct WorkStack {
    #[cfg(feature = "alloc")]
    inner: alloc::vec::Vec<ErasedFrame>,

    #[cfg(not(feature = "alloc"))]
    inner: [MaybeUninit<ErasedFrame>; MAX_DEPTH],

    #[cfg(not(feature = "alloc"))]
    len: usize,
}

// Frames with lifetimes erased to 'static for storage.
// Safety contract (upheld by decode_tree): every pushed frame is popped and
// consumed before the call returns, so the 'static-cast references never
// actually escape the real 'src / 'bump lifetimes.
type ErasedFrame = WorkFrame<'static, 'static>;
```

### WorkStack public API

```rust
impl WorkStack {
    /// Create an empty stack.  With `alloc`, allocates no heap memory yet.
    pub fn new() -> Self;

    /// (alloc only) Pre-allocate capacity for `n` frames.
    #[cfg(feature = "alloc")]
    pub fn with_capacity(n: usize) -> Self;

    /// (alloc only) Reserve capacity for at least `additional` more frames.
    #[cfg(feature = "alloc")]
    pub fn reserve(&mut self, additional: usize);

    /// Current depth (number of open aggregate frames).
    pub fn depth(&self) -> usize;
}
```

### WorkStack internal push / pop / peek_mut

These are `pub(crate)` and handle the lifetime transmute boundary.

```rust
impl WorkStack {
    fn push<'s, 'b>(
        &mut self,
        frame: WorkFrame<'s, 'b>,
        max_depth: usize,
    ) -> Result<(), Resp3Error> {
        if self.depth() >= max_depth {
            return Err(Resp3Error::DepthLimitExceeded);
        }
        // Safety: erasing lifetimes for storage; see ErasedFrame contract above.
        let erased: ErasedFrame = unsafe { core::mem::transmute(frame) };
        // (cfg-gated push to Vec or fixed array)
    }

    fn peek_mut<'s, 'b>(&mut self) -> Option<&mut WorkFrame<'s, 'b>> {
        // Safety: restoring lifetimes; caller ensures 's/'b are still live.
        // (pointer cast, not transmute, to avoid moving out of the storage)
    }

    fn pop<'s, 'b>(&mut self) -> Option<WorkFrame<'s, 'b>> {
        // Safety: same as peek_mut; frame is moved out and immediately consumed.
    }

    fn reset(&mut self) {
        // clear len (fixed) or Vec::clear() (alloc); called at decode_tree entry
    }
}
```

**Why `transmute` is sound here:**
- `WorkFrame<'a, 'b>` and `WorkFrame<'static, 'static>` have identical size and
  alignment (lifetimes are compile-time only, zero runtime bytes).
- `decode_tree` holds a `&mut BumpArena<'bump>` (keeping the arena allocation alive)
  and a `&'src [u8]` (keeping the source buffer alive) for the entire call.
- `reset()` is called at the start of every `decode_tree` call; the stack is
  asserted to be empty on entry.
- No frame reference escapes past the end of `decode_tree` — all frames are popped
  and consumed within the loop, or the function returns `Err`.

---

## 4. MAX_DEPTH Constant (no-alloc cap)

```rust
/// Maximum nesting depth for the no-`alloc` fixed stack.
/// With the `alloc` feature this is not a hard limit; `max_depth` governs instead.
pub const MAX_DEPTH: usize = 128;
```

Placed in `tree.rs`, re-exported from the crate root alongside `WorkStack`.
`MAX_DEPTH * size_of::<WorkFrame>()` ≈ 5–6 KB — acceptable on typical embedded
stacks. Embedded users can override by adjusting their `max_depth` argument (the
fixed array is only sized to `MAX_DEPTH`, so passing a smaller `max_depth` uses
less effective depth without changing the struct size).

---

## 5. Updated Public API

```rust
/// Decode a single RESP3 frame from `src` into a fully-resolved [`Tree`].
///
/// `stack` is caller-supplied scratch space; construct it once and reuse across
/// calls to avoid repeated allocation.  It is always empty on entry and exit.
///
/// `max_depth` is the maximum number of simultaneously open aggregate frames.
/// Without the `alloc` feature it is additionally capped at [`MAX_DEPTH`].
pub fn decode_tree<'src, 'bump>(
    src: &'src [u8],
    bump: &mut BumpArena<'bump>,
    stack: &mut WorkStack,
    max_depth: usize,
) -> Result<Frame<Tree<'src, 'bump>>, Resp3Error>
```

This is a **breaking change** to the existing signature (adds `stack`). All call
sites and tests must be updated: construct a `WorkStack` in the test body and pass
it in.  Suggested one-line migration for tests:

```rust
let mut stack = WorkStack::new();
decode_tree(src, &mut bump, &mut stack, 8)
```

---

## 6. Main Loop Algorithm

```
fn decode_tree_impl<'src, 'bump>(
    src, bump, stack, max_depth
) -> Result<(Tree<'src, 'bump>, usize), Resp3Error>

    stack.reset();
    let mut cursor = 0usize;

    'outer: loop
        let (value, n) = Value::decode_raw(&src[cursor..])?;
        cursor += n;

        let mut result: Tree = match value {

            // ── scalars / streamed ─────────────────────────────────────────
            SimpleString | Integer | ... => Tree::Leaf(value),

            // ── Array / Set / Push ─────────────────────────────────────────
            Array { len, .. } | Set { len, .. } | Push { len, .. } =>
                if len == 0:
                    produce empty Tree::Array/Set/Push immediately  (no frame push)
                else:
                    alloc slots: &'bump mut [MaybeUninit<Tree>; len] from bump
                    stack.push(FillChildren { kind, slots, filled: 0 }, max_depth)?
                    continue 'outer   // go decode first child

            // ── Map ────────────────────────────────────────────────────────
            Map { len, .. } =>
                if len == 0: produce empty Tree::Map immediately
                else:
                    alloc pair slots from bump
                    stack.push(FillPairs { kind: Map, slots, filled: 0, pending_key: None }, max_depth)?
                    continue 'outer

            // ── Attribute ──────────────────────────────────────────────────
            Attribute { len, .. } =>
                // depth covers both pairs and the inner reply
                if stack.depth() >= max_depth: return Err(DepthLimitExceeded)
                alloc inner_slot: &'bump mut MaybeUninit<Tree> from bump
                alloc pair slots from bump
                // push deeper frame first (inner reply), shallower on top (pairs)
                stack.push(FillAttrInner { attribs: &[], inner_slot }, max_depth)?
                stack.push(FillPairs { kind: AttrPairs, slots, filled: 0, pending_key: None }, max_depth)?
                continue 'outer
        }

        // ── propagate completed `result` up through parent frames ──────────
        'pop: loop
            if stack.depth() == 0:
                return Ok((result, cursor))   // top-level value complete

            match stack.peek_mut():

                FillChildren { kind, slots, filled } =>
                    slots[filled].write(result);  filled += 1
                    if filled == slots.len():
                        pop frame
                        finalize &'bump [Tree] slice  (from_raw_parts)
                        result = Tree::Array/Set/Push(children)
                        // fall through 'pop to hand result to grandparent
                    else:
                        continue 'outer   // more children to decode

                FillPairs { kind, slots, filled, pending_key } =>
                    match pending_key.take():
                        None =>
                            *pending_key = Some(result)   // store key
                            continue 'outer               // decode value
                        Some(key) =>
                            slots[filled].write((key, result));  filled += 1
                            if filled == slots.len():
                                pop frame
                                finalize &'bump [(Tree,Tree)] slice
                                match kind:
                                    Map =>
                                        result = Tree::Map(pairs)
                                        // fall through 'pop
                                    AttrPairs =>
                                        // patch attribs into the FillAttrInner below
                                        if let FillAttrInner { attribs, .. } = stack.peek_mut():
                                            *attribs = pairs
                                        continue 'outer   // decode the inner reply
                            else:
                                continue 'outer

                FillAttrInner { attribs, inner_slot } =>
                    inner_slot.write(result)
                    let inner: &'bump Tree = inner_slot.assume_init_ref()
                    let attribs = *attribs
                    pop frame
                    result = Tree::Attribute { attribs, inner }
                    // fall through 'pop
```

---

## 7. Attribute Two-Phase Detail

`Attribute` pushes **two frames** in a specific order so the stack state always
matches the wire-format position:

```
After parsing |N header:
  stack: [..., FillAttrInner{attribs:&[], inner_slot}, FillPairs{kind:AttrPairs, ...}]
                ↑ deeper (pushed first)                 ↑ top (pushed second)

After all N pairs decoded and FillPairs popped:
  → patch FillAttrInner.attribs = finalized pairs slice
  stack: [..., FillAttrInner{attribs: &[(k,v),...], inner_slot}]
  → continue 'outer to decode the inner reply

After inner reply decoded:
  → pop FillAttrInner, assemble Tree::Attribute{attribs, inner}
```

Both frames count as **one** nesting level for `max_depth`.  Use a separate `depth`
counter (incremented when either frame is pushed, decremented when `FillAttrInner`
is popped) rather than `stack.depth()` raw, to preserve exact parity with the old
recursive semantics.

The "pre-allocate `inner_slot` before `pair_slots`" ordering means the arena layout
for an Attribute is: `[inner_slot][pair_slots][child allocations...]`. This matches
the recursive version (line 92 in original `tree.rs`) and is safe — arena pointers
are stable for `'bump` regardless of interleaved allocation order.

---

## 8. max_depth Semantics (Preserved Exactly)

The depth check `depth >= max_depth && len > 0` is applied **before pushing any
frame**, identical to the recursive guard `if depth >= max_depth { return Err }`.
Existing tests (especially the depth-boundary battery in `tree.rs`) pass without
modification.

- `max_depth = 0`: any non-empty aggregate is rejected immediately.
- Empty aggregates (`len = 0`): produce a `Tree` directly with no frame push;
  `max_depth` is not checked (matches current behaviour).
- With `alloc`, `max_depth` is the only cap — `WorkStack::with_capacity(max_depth)`
  is the recommended setup for bounded-memory environments.
- Without `alloc`, `max_depth` is additionally capped at `MAX_DEPTH`.

---

## 9. unsafe Inventory

| Location | Operation | Justification |
|---|---|---|
| `WorkStack::push` | `transmute WorkFrame<'s,'b> → ErasedFrame` | Lifetimes are zero-size; frame is always consumed before `'s`/`'b` end |
| `WorkStack::peek_mut` | pointer cast `*mut ErasedFrame → *mut WorkFrame<'s,'b>` | Inverse of push; `'s`/`'b` still live (caller holds `src`/`bump` borrows) |
| `WorkStack::pop` | `transmute ErasedFrame → WorkFrame<'s,'b>` + `assume_init_read` | Frame written once, read once, slot not accessed again |
| `decode_children` equivalent | `from_raw_parts` on fully-written slots | Every slot written before cast (loop invariant) |
| `inner_slot.assume_init_ref()` | Single write then single read | Written by `FillAttrInner` branch, read once to build `Tree::Attribute` |
| Frame array init (no-alloc) | `[MaybeUninit::uninit(); MAX_DEPTH]` | Standard `MaybeUninit` array initialisation pattern |

---

## 10. Files to Change

| File | Change |
|---|---|
| `src/lib.rs` | Add `extern crate alloc` under `#[cfg(feature = "alloc")]`; re-export `WorkStack`, `MAX_DEPTH` |
| `src/tree.rs` | Replace recursive helpers with `WorkStack`, `WorkFrame`, `decode_tree_impl`; update `decode_tree` signature |

No other files change.

---

## 11. Test Migration

Every existing test constructs a local `WorkStack` and passes it to `decode_tree`:

```rust
// Before
let (tree, n) = decode_tree(src, &mut bump, 8).unwrap().complete().unwrap();

// After
let mut stack = WorkStack::new();
let (tree, n) = decode_tree(src, &mut bump, &mut stack, 8).unwrap().complete().unwrap();
```

Add new tests:
- `test_workstack_reuse`: two sequential `decode_tree` calls on the same `WorkStack`;
  assert second call succeeds and stack depth returns to 0.
- `test_workstack_with_capacity` (alloc only): `WorkStack::with_capacity(4)`,
  decode a depth-4 structure, assert no re-allocation occurred (check `Vec::capacity`
  is unchanged).
- `test_max_depth_exceeds_fixed_limit` (no-alloc only): `max_depth > MAX_DEPTH`
  returns `DepthLimitExceeded` before touching the wire data.
