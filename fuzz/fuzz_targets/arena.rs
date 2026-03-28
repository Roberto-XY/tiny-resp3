#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;
use tiny_resp3::BumpArena;

#[derive(Arbitrary, Debug)]
enum Op {
    AllocU8 { len: u8 },
    AllocU32 { len: u8 },
    AllocU64 { len: u8 },
    AllocOneU128,
}

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);

    let arena_size = match u.int_in_range(0..=4096) {
        Ok(s) => s,
        Err(_) => return,
    };

    let mut backing = vec![0u8; arena_size];

    // We use a block to ensure the arena is dropped before we might want to
    // reuse the buffer (though in this fuzzer we just run once per data).
    {
        let mut arena = BumpArena::new(&mut backing);
        let mut allocations = Vec::new();

        while let Ok(op) = u.arbitrary::<Op>() {
            match op {
                Op::AllocU8 { len } => {
                    if let Ok(slice) = arena.alloc_slice_uninit::<u8>(len as usize) {
                        allocations.push((slice.as_ptr() as usize, slice.len() * 1, 1));
                    }
                }
                Op::AllocU32 { len } => {
                    if let Ok(slice) = arena.alloc_slice_uninit::<u32>(len as usize) {
                        allocations.push((slice.as_ptr() as usize, slice.len() * 4, 4));
                    }
                }
                Op::AllocU64 { len } => {
                    if let Ok(slice) = arena.alloc_slice_uninit::<u64>(len as usize) {
                        allocations.push((slice.as_ptr() as usize, slice.len() * 8, 8));
                    }
                }
                Op::AllocOneU128 => {
                    if let Ok(one) = arena.alloc_one::<u128>() {
                        allocations.push((one.as_ptr() as usize, 16, 16));
                    }
                }
            }
        }

        // Verify all allocations are within bounds, properly aligned, and disjoint.
        let buf_start = backing.as_ptr() as usize;
        let buf_end = buf_start + backing.len();

        for i in 0..allocations.len() {
            let (ptr, size, align) = allocations[i];
            assert!(ptr >= buf_start, "allocation start out of bounds");
            if size > 0 {
                assert!(ptr + size <= buf_end, "allocation end out of bounds");
            } else {
                assert!(ptr <= buf_end, "zero-size allocation pointer out of bounds");
            }
            assert_eq!(ptr % align, 0, "allocation misaligned");

            for j in i + 1..allocations.len() {
                let (ptr2, size2, _) = allocations[j];
                // Check for overlap: [ptr, ptr+size) and [ptr2, ptr2+size2)
                let end = ptr + size;
                let end2 = ptr2 + size2;
                let overlap = ptr < end2 && ptr2 < end;
                assert!(!overlap, "overlapping allocations detected");
            }
        }
    }
});
