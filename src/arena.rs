use core::mem::{MaybeUninit, align_of, size_of};

use crate::error::Resp3Error;

/// Bump allocator over a caller-provided byte slice.
///
/// Allocations are handed out sequentially with proper alignment. Memory
/// cannot be reclaimed individually; the intended pattern is to let the arena
/// (and all allocations from it) go out of scope, then pass the same backing
/// buffer to a new [`BumpArena::new`] call. Because allocations carry the
/// backing buffer's lifetime `'mem`, the borrow checker enforces that no live
/// allocations remain before the buffer can be re-borrowed.
///
/// ```ignore
/// let mut backing = [0u8; 1024];
/// loop {
///     let mut arena = BumpArena::new(&mut backing);
///     // ... allocate, use, let allocations drop ...
/// } // arena drops here; backing is free for the next iteration
/// ```
///
/// The key lifetime design: [`alloc_slice_uninit`](BumpArena::alloc_slice_uninit)
/// returns `&'mem mut [MaybeUninit<T>]` tied to the *backing buffer* lifetime
/// `'mem`, not to the borrow of `&mut self`. This allows multiple live
/// allocations to coexist while also permitting subsequent calls to the arena.
pub struct BumpArena<'mem> {
    buf: &'mem mut [u8],
    offset: usize,
}

impl<'mem> BumpArena<'mem> {
    pub fn new(buf: &'mem mut [u8]) -> Self {
        Self { buf, offset: 0 }
    }

    /// Consume the arena and return the entire backing buffer.
    ///
    /// Useful when you need to recover the buffer reference mid-function rather
    /// than relying on scope-based dropping. Callers must ensure all slices
    /// previously allocated from this arena are no longer live — the `'mem`
    /// lifetime on those slices ties them to the backing buffer, not to this
    /// struct, so the compiler cannot enforce this invariant here.
    ///
    /// For the common tight-loop pattern, prefer simply letting the arena drop
    /// at the end of the loop body instead.
    pub fn into_buf(self) -> &'mem mut [u8] {
        self.buf
    }

    /// Number of bytes used so far.
    pub fn used(&self) -> usize {
        self.offset
    }

    /// Allocate space for `len` values of type `T`, uninitialized.
    ///
    /// Returns a slice with lifetime `'mem` (the backing buffer's lifetime),
    /// independent of the borrow of `&mut self`. This means the arena can be
    /// used again for further allocations while this slice is still live.
    ///
    /// Returns [`Resp3Error::ArenaFull`] if the buffer has insufficient space.
    pub fn alloc_slice_uninit<T>(
        &mut self,
        len: usize,
    ) -> Result<&'mem mut [MaybeUninit<T>], Resp3Error> {
        // A zero-length slice needs no backing memory, but slice::from_raw_parts_mut
        // still requires the pointer to be non-null and aligned for T even when len=0.
        // Using the buffer's raw pointer is unsafe here: an empty Vec<u8> (or any
        // u8-aligned slice) can have a dangling pointer whose address is not a multiple
        // of align_of::<T>().  Return a properly-typed NonNull::dangling() instead,
        // which always satisfies these preconditions.
        if len == 0 {
            let ptr = core::ptr::NonNull::<MaybeUninit<T>>::dangling().as_ptr();
            // Safety: ptr is non-null and aligned (NonNull::dangling() returns a pointer
            // at address align_of::<T>()), and len = 0 so no memory is ever accessed.
            return Ok(unsafe { core::slice::from_raw_parts_mut(ptr, 0) });
        }

        let align = align_of::<T>();
        let elem_size = size_of::<MaybeUninit<T>>();

        // Align the current offset (guarded against overflow).
        let aligned = self
            .offset
            .checked_add(align - 1)
            .map(|x| x & !(align - 1))
            .ok_or(Resp3Error::ArenaFull)?;

        // Compute end offset (guarded against overflow).
        let end = elem_size
            .checked_mul(len)
            .and_then(|s| aligned.checked_add(s))
            .ok_or(Resp3Error::ArenaFull)?;

        if end > self.buf.len() {
            return Err(Resp3Error::ArenaFull);
        }

        self.offset = end;

        // Safety:
        // - `aligned` and `end` are within `self.buf` (checked above).
        // - The byte range `[aligned, end)` is exclusively owned by this
        //   allocation: the bump pointer only moves forward, so no previous
        //   or future call to `alloc_slice_uninit` returns overlapping memory.
        // - `MaybeUninit<T>` has the same alignment as `T` (satisfied by the
        //   alignment step above) and imposes no validity constraint.
        // - The lifetime `'mem` on the return type is the backing buffer's
        //   lifetime, NOT the lifetime of `&mut self`. Once this method returns,
        //   the borrow of `self` ends; the returned slice continues to live for
        //   `'mem`. Multiple such slices can coexist because they are disjoint.
        let ptr = unsafe { self.buf.as_mut_ptr().add(aligned) as *mut MaybeUninit<T> };
        Ok(unsafe { core::slice::from_raw_parts_mut(ptr, len) })
    }

    /// Allocate space for a single value of type `T`, uninitialized.
    pub fn alloc_one<T>(&mut self) -> Result<&'mem mut MaybeUninit<T>, Resp3Error> {
        let slice = self.alloc_slice_uninit::<T>(1)?;
        Ok(&mut slice[0])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_basic_alloc() {
        let mut backing = [0u8; 64];
        let mut arena = BumpArena::new(&mut backing);
        let s = arena.alloc_slice_uninit::<u32>(4).unwrap();
        assert_eq!(s.len(), 4);
        assert_eq!(arena.used(), 16); // 4 * size_of::<u32>()
    }

    #[test]
    fn test_two_allocations_no_overlap() {
        let mut backing = [0u8; 64];
        let mut arena = BumpArena::new(&mut backing);
        let a = arena.alloc_slice_uninit::<u8>(3).unwrap();
        let b = arena.alloc_slice_uninit::<u8>(3).unwrap();
        let a_ptr = a.as_ptr() as usize;
        let b_ptr = b.as_ptr() as usize;
        // b starts at or after a ends
        assert!(b_ptr >= a_ptr + 3);
    }

    #[test]
    fn test_alignment() {
        let mut backing = [0u8; 64];
        let mut arena = BumpArena::new(&mut backing);
        // Allocate a u8 to misalign the offset
        let _ = arena.alloc_slice_uninit::<u8>(1).unwrap();
        // Now allocate a u32; its pointer must be 4-byte aligned
        let s = arena.alloc_slice_uninit::<u32>(1).unwrap();
        let ptr = s.as_ptr() as usize;
        assert_eq!(ptr % align_of::<u32>(), 0);
    }

    #[test]
    fn test_arena_full() {
        let mut backing = [0u8; 4];
        let mut arena = BumpArena::new(&mut backing);
        assert_eq!(
            arena.alloc_slice_uninit::<u8>(5).unwrap_err(),
            Resp3Error::ArenaFull
        );
    }

    #[test]
    fn test_zero_len_alloc() {
        let mut backing = [0u8; 4];
        let mut arena = BumpArena::new(&mut backing);
        let s = arena.alloc_slice_uninit::<u32>(0).unwrap();
        assert_eq!(s.len(), 0);
        // offset did not advance beyond alignment
        assert!(arena.used() <= align_of::<u32>());
    }

    #[test]
    fn test_recreate_allows_reuse() {
        let mut backing = [0u8; 8];
        {
            let mut arena = BumpArena::new(&mut backing);
            arena.alloc_slice_uninit::<u8>(8).unwrap();
            assert_eq!(
                arena.alloc_slice_uninit::<u8>(1).unwrap_err(),
                Resp3Error::ArenaFull
            );
        } // arena and all allocations drop here; backing is free
        // After recreating, the full buffer is available again
        let mut arena = BumpArena::new(&mut backing);
        assert!(arena.alloc_slice_uninit::<u8>(8).is_ok());
    }

    #[test]
    fn test_into_buf_recovers_buffer() {
        let mut backing = [0u8; 8];
        let arena = BumpArena::new(&mut backing);
        let buf = arena.into_buf();
        // Buffer is fully usable again via a new arena
        let mut arena2 = BumpArena::new(buf);
        assert!(arena2.alloc_slice_uninit::<u8>(8).is_ok());
    }

    #[test]
    fn test_len_overflow_returns_arena_full() {
        let mut backing = [0u8; 64];
        let mut arena = BumpArena::new(&mut backing);
        // usize::MAX elements of u8 would overflow the offset computation
        assert_eq!(
            arena.alloc_slice_uninit::<u8>(usize::MAX).unwrap_err(),
            Resp3Error::ArenaFull
        );
    }

    // --- Regression: zero-length alloc on empty or misaligned buffer ---

    #[test]
    fn test_zero_len_alloc_on_zero_size_backing() {
        // Regression for: alloc_slice_uninit::<T>(0) on an empty backing slice
        // passed the bump-pointer guards (end=0 ≤ buf.len()=0) and called
        // slice::from_raw_parts_mut with the buffer's raw pointer.  For an empty
        // slice or a Vec<u8>::new(), that pointer is a u8-aligned dangling sentinel
        // (addr 1 on most platforms) — not aligned for larger T like u64.
        // The nightly UB checker inside from_raw_parts_mut panics in this case.
        //
        // Fix: len==0 returns NonNull::<MaybeUninit<T>>::dangling() which is always
        // non-null and properly aligned for T, bypassing the buffer entirely.
        let mut backing = [0u8; 0]; // zero-size array; pointer alignment is 1
        let mut arena = BumpArena::new(&mut backing);
        // u64 needs 8-byte alignment; the buffer pointer does not guarantee that.
        let s = arena.alloc_slice_uninit::<u64>(0).unwrap();
        assert_eq!(s.len(), 0);
        assert_eq!(arena.used(), 0);
    }

    // --- Gap 3: elem_size × len multiplication overflow ---

    #[test]
    fn test_elem_size_mul_overflow_returns_arena_full() {
        // u8 with usize::MAX hits the bounds check (1 * usize::MAX doesn't overflow),
        // not the checked_mul path. Use u64 (elem_size=8): 8 * usize::MAX overflows
        // usize, so checked_mul returns None → ArenaFull via the overflow guard.
        let mut backing = [0u8; 64];
        let mut arena = BumpArena::new(&mut backing);
        assert_eq!(
            arena.alloc_slice_uninit::<u64>(usize::MAX).unwrap_err(),
            Resp3Error::ArenaFull
        );
    }

    // --- Gap 4: used() accurately reflects alignment padding ---

    #[test]
    fn test_used_reflects_alignment_padding() {
        let mut backing = [0u8; 64];
        let mut arena = BumpArena::new(&mut backing);
        // After a single u8 the offset is 1.
        let _ = arena.alloc_slice_uninit::<u8>(1).unwrap();
        assert_eq!(arena.used(), 1);
        // A u32 allocation must align to 4 bytes: offset jumps from 1 → 4, then
        // advances by 4 more to 8.
        let _ = arena.alloc_slice_uninit::<u32>(1).unwrap();
        assert_eq!(arena.used(), 8);
        // A second u8 sits at offset 8 (already aligned), advancing to 9.
        let _ = arena.alloc_slice_uninit::<u8>(1).unwrap();
        assert_eq!(arena.used(), 9);
    }

    #[test]
    fn test_offset_overflow() {
        let mut backing = [0u8; 64];
        let mut arena = BumpArena::new(&mut backing);
        arena.offset = usize::MAX - 1;
        // align_of::<u64>() is 8. aligned would be usize::MAX + something which overflows.
        assert_eq!(
            arena.alloc_slice_uninit::<u64>(1).unwrap_err(),
            Resp3Error::ArenaFull
        );
    }

    #[test]
    fn test_alloc_one_fail() {
        let mut backing = [0u8; 1];
        let mut arena = BumpArena::new(&mut backing);
        // u64 needs 8 bytes, backing has 1.
        assert_eq!(arena.alloc_one::<u64>().unwrap_err(), Resp3Error::ArenaFull);
    }
}
