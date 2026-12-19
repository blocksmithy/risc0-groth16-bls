//! A count in the input must not make the verifier reserve memory for it. The allocator below records
//! the largest single request: without it, a reservation that the machine can serve would go unnoticed,
//! and one that it cannot serve would abort the test process instead of failing the test.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use groth16_bls_verify::{parse_proof, parse_public, parse_vk, Error};

struct Recording;

static LARGEST: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Recording {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LARGEST.fetch_max(layout.size(), Ordering::Relaxed);
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        LARGEST.fetch_max(new_size, Ordering::Relaxed);
        System.realloc(ptr, layout, new_size)
    }
}

#[global_allocator]
static ALLOCATOR: Recording = Recording;

const VK: &[u8] = include_bytes!("../testdata/vk.portable.bin");
const PROOF: &[u8] = include_bytes!("../testdata/proof.portable.bin");
const PUBLIC: &[u8] = include_bytes!("../testdata/public.portable.bin");

/// `count` written over the big-endian u32 at `at`, whose value in the file must be `was`.
fn with_count(file: &[u8], at: usize, was: u32, count: u32) -> Vec<u8> {
    assert_eq!(file[at..at + 4], was.to_be_bytes(), "no count field at {at}");
    let mut out = file.to_vec();
    out[at..at + 4].copy_from_slice(&count.to_be_bytes());
    out
}

// One test on purpose: the recorded maximum belongs to the whole process.
#[test]
fn counts_do_not_reserve_memory() {
    // Offsets from the layouts in go/serialize/portable.go.
    let ic_count = 48 + 3 * 96;
    let vk_n_c = ic_count + 4 + 7 * 48;
    let committed_count = vk_n_c + 4 + 2 * 96;
    type Parse = fn(&[u8]) -> Result<(), Error>;
    let vk: Parse = |b| parse_vk(b).map(|_| ());
    let proof: Parse = |b| parse_proof(b).map(|_| ());
    let public: Parse = |b| parse_public(b).map(|_| ());

    for (name, parse, file, at, was) in [
        ("proof nC", proof, PROOF, 192, 1),
        ("vk ic_count", vk, VK, ic_count, 7),
        ("vk nC", vk, VK, vk_n_c, 1),
        ("vk committed_count", vk, VK, committed_count, 0),
        ("public n_inner", public, PUBLIC, 0, 5),
    ] {
        assert_eq!(parse(file), Ok(()), "{name}: the unchanged file must parse");
        // A million would fit into memory, so only the recorded size shows the fault.
        for count in [1_000_000, u32::MAX] {
            let bad = with_count(file, at, was, count);
            LARGEST.store(0, Ordering::Relaxed);
            let got = parse(&bad);
            let largest = LARGEST.load(Ordering::Relaxed);
            assert!(got.is_err(), "{name} = {count} was accepted");
            assert!(largest < 64 * 1024, "{name} = {count} reserved {largest} bytes at once");
        }
    }
}
