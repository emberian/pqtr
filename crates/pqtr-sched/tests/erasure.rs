//! Erasure, as the allocator sees it. A punctured master must not leave a
//! node value it held in memory that it has given back: a value that was
//! only dropped from a list, and never wiped where it was stored, stays in
//! the freed buffer for whoever reads the process's memory later, and a
//! seed under the punctured prefix follows from it.
//!
//! This test binary has its own global allocator. While a set of 32-byte
//! values is being watched, every block that is freed is searched for each
//! of them first.
#![allow(unsafe_code)] // the allocator
use pqtr_sched::*;
use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::Mutex;
use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering::SeqCst};
use zeroize::Zeroizing;

struct Watch;

static VALUES: AtomicPtr<[u8; 32]> = AtomicPtr::new(std::ptr::null_mut());
static COUNT: AtomicUsize = AtomicUsize::new(0);
static HITS: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every request goes to the system allocator unchanged, except
// that memory is handed out zeroed, so that the search below reads bytes
// that were written. `realloc` is the trait's default: a new block, a copy
// and `dealloc` of the old one, so a list that grows gives its old buffer
// back through the search.
unsafe impl GlobalAlloc for Watch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let values = VALUES.load(SeqCst);
        if !values.is_null() && layout.size() >= 32 {
            // SAFETY: `values` points at COUNT arrays that `frees_holding`
            // leaked, and the block is live and `layout.size()` bytes long.
            let values = unsafe { std::slice::from_raw_parts(values, COUNT.load(SeqCst)) };
            let byte = |i: usize| unsafe { ptr.add(i).read_volatile() };
            let held = (0..=layout.size() - 32).any(|at| {
                let first = byte(at);
                values
                    .iter()
                    .any(|v| v[0] == first && (1..32).all(|k| v[k] == byte(at + k)))
            });
            if held {
                HITS.fetch_add(1, SeqCst);
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static WATCH: Watch = Watch;

/// One watch at a time. A test that failed while it held the turn does not
/// fail the others.
static TURN: Mutex<()> = Mutex::new(());

fn turn() -> std::sync::MutexGuard<'static, ()> {
    TURN.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Run `f` and count the blocks freed meanwhile that held one of `values`.
fn frees_holding(values: Vec<[u8; 32]>, f: impl FnOnce()) -> usize {
    assert!(!values.is_empty());
    COUNT.store(values.len(), SeqCst);
    HITS.store(0, SeqCst);
    VALUES.store(Box::leak(values.into_boxed_slice()).as_mut_ptr(), SeqCst);
    f();
    VALUES.store(std::ptr::null_mut(), SeqCst);
    HITS.load(SeqCst)
}

/// Bytes of one exported node: prefix length, prefix, value.
const NODE: usize = 2 + 33 + 32;

/// Every node value the master holds.
fn held(master: &Master) -> Vec<[u8; 32]> {
    let state = master.export();
    assert_eq!(state.len() % NODE, 0);
    state
        .chunks(NODE)
        .map(|c| c[NODE - 32..].try_into().unwrap())
        .collect()
}

fn tag(epoch: u64, lane: u64, outcome: u32) -> Tag {
    Tag::new(
        Kind::OwnChain,
        Slot {
            chain_id: 42,
            epoch,
            round: lane,
            outcome,
        },
    )
}

fn secret() -> [u8; 32] {
    std::array::from_fn(|i| 0xa0 ^ (i as u8).wrapping_mul(37).wrapping_add(1))
}

/// The watch works: a freed block that holds a watched value is counted,
/// at any offset, and one that was wiped first is not.
#[test]
fn the_watch_sees_a_value_in_a_freed_block() {
    let _turn = turn();
    let s = secret();
    for offset in [0, 1, 7, 40] {
        let hits = frees_holding(vec![s], || {
            let mut block = vec![0x11u8; offset];
            block.extend(s);
            block.extend([0x22; 5]);
            drop(black_box(block));
        });
        assert!(hits >= 1, "offset {offset}");
    }
    let hits = frees_holding(vec![s], || {
        let mut block = Zeroizing::new(Vec::with_capacity(64));
        block.extend(s);
        drop(black_box(block));
    });
    assert_eq!(hits, 0);
    let other: [u8; 32] = std::array::from_fn(|i| s[i] ^ u8::from(i == 31));
    let hits = frees_holding(vec![s], || drop(black_box(other.to_vec())));
    assert_eq!(hits, 0);
}

/// No puncture gives back memory that holds a node value the master had
/// before it: not the punctured ancestor (for a fresh master, the master
/// secret itself), not a node inside the punctured subtree, and not an old
/// copy of a node that is kept.
#[test]
fn a_puncture_frees_no_node_value() {
    let _turn = turn();
    let mut master = Master::from_secret(Zeroizing::new(secret()));
    let (a, b, c) = (tag(7, 3, 1), tag(7, 900, 0), tag(8, 3, 1));
    assert_eq!(held(&master), [secret()]);

    // One tag of a fresh master: the root is the ancestor.
    let before = held(&master);
    let hits = frees_holding(before, || master.puncture(a));
    assert_eq!(hits, 0, "the master secret was freed unwiped");
    assert!(!master.covers(a) && master.covers(b) && master.covers(c));
    let state = held(&master);
    assert!(state.len() > 200 && !state.contains(&secret()));

    // A lane elsewhere in the epoch: one stored node is the ancestor and
    // leaves many siblings, the others are kept.
    let hits = frees_holding(state, || master.puncture_lane(b));
    assert_eq!(hits, 0, "a lane puncture freed a node value unwiped");
    assert!(!master.covers(b) && !master.covers(tag(7, 900, 5)) && master.covers(tag(7, 901, 0)));

    // The whole epoch: every stored node below it is inside the subtree.
    let state = held(&master);
    let hits = frees_holding(state.clone(), || master.puncture_epoch(42, 7));
    assert_eq!(hits, 0, "an epoch puncture freed a node value unwiped");
    assert!(!master.covers(tag(7, 901, 0)) && master.covers(c));
    let after = held(&master);
    assert!(after.len() < state.len() && after.iter().all(|v| state.contains(v)));

    // Dropping the master wipes what is left.
    let hits = frees_holding(after, || drop(master));
    assert_eq!(hits, 0, "a dropped master freed a node value unwiped");
}

/// The same through the release rule of an exclusive lane, which punctures
/// the lane after releasing the decided outcome.
#[test]
fn resolving_a_lane_frees_no_node_value() {
    let _turn = turn();
    let mut master = Master::from_secret(Zeroizing::new(secret()));
    let (won, lost) = (tag(7, 31, 0), tag(7, 31, 1));
    let epoch = master.commit(0, &[won, lost, tag(7, 32, 0)]).unwrap();
    let mut chain = Resolver::new(42, 7);
    let resolution = Resolution {
        kind: Kind::OwnChain,
        outcomes: 3,
        deadline: 10,
        verifier: vec![],
    };
    chain.found(31, resolution).unwrap();
    struct First;
    impl Evidence for First {
        fn kind(&self) -> Kind {
            Kind::OwnChain
        }
        fn outcome(&self, _: &[u8], _: Tag, _: &[u8]) -> Option<u32> {
            Some(0)
        }
    }
    chain.submit(Kind::OwnChain, 31, 1, &[], &First).unwrap();
    chain.commit(1).unwrap();
    let decision = chain.decision(Kind::OwnChain, 31).unwrap();
    let before = held(&master);
    let mut release = None;
    let hits = frees_holding(before, || {
        release = Some(master.resolve(&epoch, &decision));
    });
    assert_eq!(hits, 0, "resolving freed a node value unwiped");
    assert_eq!(release.unwrap().unwrap().tag, won);
    assert!(!master.covers(won) && !master.covers(lost) && master.covers(tag(7, 32, 0)));
}
