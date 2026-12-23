//! Erasure, as the allocator sees it. This binary runs under the crate's
//! wiping allocator over a probe that keeps every live block in a list and
//! looks at every block it gets back.
#![allow(unsafe_code)] // the allocator
use function_release::{Adversary, Config, Coupling, Faults, Field, Mode, Order, Stock, Wiping};
use pqtr_sched::{Kind, Slot, Tag};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

/// Before every block: the next and the previous block and the size.
#[repr(C)]
struct Head {
    next: *mut Head,
    prev: *mut Head,
    size: usize,
}
struct Probe;
static LOCK: AtomicBool = AtomicBool::new(false);
static mut FIRST: *mut Head = std::ptr::null_mut();
/// Blocks that came back with a byte that is not zero.
static DIRTY: AtomicUsize = AtomicUsize::new(0);
/// Blocks handed out of the size asked about.
static SIZE: AtomicUsize = AtomicUsize::new(usize::MAX);
static MADE: AtomicUsize = AtomicUsize::new(0);

fn locked<T>(f: impl FnOnce() -> T) -> T {
    while LOCK.swap(true, SeqCst) {
        std::hint::spin_loop()
    }
    let out = f();
    LOCK.store(false, SeqCst);
    out
}
fn padded(l: Layout) -> (Layout, usize) {
    let align = l.align().max(align_of::<Head>());
    let room = size_of::<Head>().next_multiple_of(align);
    (
        Layout::from_size_align(room + l.size(), align).unwrap(),
        room,
    )
}

// SAFETY: a block is a System block with `room` bytes before it that hold
// its Head just before the pointer handed out. The list is only touched
// under the lock, and nothing under the lock allocates.
unsafe impl GlobalAlloc for Probe {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let (whole, room) = padded(l);
        unsafe {
            let p = System.alloc_zeroed(whole);
            if p.is_null() {
                return p;
            }
            let p = p.add(room);
            let head = p.sub(size_of::<Head>()) as *mut Head;
            locked(|| {
                *head = Head {
                    next: FIRST,
                    prev: std::ptr::null_mut(),
                    size: l.size(),
                };
                if !FIRST.is_null() {
                    (*FIRST).prev = head
                }
                FIRST = head;
            });
            if l.size() == SIZE.load(SeqCst) {
                MADE.fetch_add(1, SeqCst);
            }
            p
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let (whole, room) = padded(l);
        unsafe {
            if std::slice::from_raw_parts(p, l.size())
                .iter()
                .any(|&b| b != 0)
            {
                DIRTY.fetch_add(1, SeqCst);
            }
            let head = p.sub(size_of::<Head>()) as *mut Head;
            locked(|| {
                let Head { next, prev, .. } = *head;
                if prev.is_null() {
                    FIRST = next
                } else {
                    (*prev).next = next
                }
                if !next.is_null() {
                    (*next).prev = prev
                }
            });
            System.dealloc(p.sub(room), whole)
        }
    }
}

#[global_allocator]
static HEAP: Wiping<Probe> = Wiping(Probe);

/// Live blocks that satisfy `f`.
fn live(f: impl Fn(&[u8]) -> bool) -> usize {
    locked(|| unsafe {
        let (mut at, mut n) = (FIRST, 0);
        while !at.is_null() {
            let body = std::slice::from_raw_parts(at.add(1) as *const u8, (*at).size);
            n += usize::from(f(body));
            at = (*at).next
        }
        n
    })
}

type Row = Vec<u32>;
/// Every sharing of a stock but the coins, which the batch opens.
fn rows(s: &Stock) -> Vec<&Row> {
    let mut out: Vec<&Row> = s.triples.iter().flat_map(|t| [&t.0, &t.1, &t.2]).collect();
    for t in &s.tables {
        out.push(&t.mask);
        out.extend(t.hi.iter().chain(&t.lo))
    }
    for m in &s.masks {
        out.extend(
            m.digits
                .iter()
                .flatten()
                .chain(&m.quantity)
                .chain(&m.lot)
                .chain([&m.side, &m.pad]),
        );
        for x in m.scale.iter().flatten() {
            out.push(&x.a);
            out.extend(&x.table)
        }
    }
    out
}

#[test]
fn nothing_of_a_batch_outlives_it() {
    // The probe sees what is not wiped.
    unsafe {
        let l = Layout::array::<u8>(64).unwrap();
        let p = Probe.alloc(l);
        p.write(7);
        Probe.dealloc(p, l);
    }
    assert_eq!(DIRTY.swap(0, SeqCst), 1);
    let slot = Slot {
        chain_id: 3,
        epoch: 1,
        round: 1,
        outcome: 0,
    };
    // One good in both modes, and two coupled books (one digit, as they need).
    let coupled = Some(Coupling { goods: 2, set: 9 });
    for (p, bits, mode, digit, coupling) in [
        (8191, 0, Mode::Bit, 2, None),
        (524287, 3, Mode::Value, 2, None),
        (8191, 0, Mode::Value, 4, coupled),
    ] {
        let cfg = Config {
            tag: Tag::new(Kind::Sealed, slot),
            field: Field::new(p),
            f: 2,
            levels: 16,
            bits,
            mode,
            tickets: 3,
            fan: 1,
            digit,
            coupling,
        };
        let orders: Vec<_> = (0..5)
            .map(|i| {
                Order::new(3 * i, i % 2 == 0, 1).in_good(i % 2 * usize::from(coupling.is_some()))
            })
            .collect();
        // Preprocessing: the first run tells the size of a deal.
        let stock = cfg.prepare(5, 1, &Adversary::default()).unwrap();
        let deal = 4 * stock.traffic.private / 6;
        assert!(deal > 4096);
        drop(stock);
        SIZE.store(deal, SeqCst);
        MADE.store(0, SeqCst);
        let stock = cfg.prepare(5, 2, &Adversary::default()).unwrap();
        // Seven dealers dealt seven parties each; no deal is left.
        assert!(MADE.load(SeqCst) >= 49);
        SIZE.store(usize::MAX, SeqCst);
        assert_eq!(live(|b| b.len() == deal), 0);
        // The batch: while the stock exists its rows are found, each once
        // beside the copy searched for.
        let bytes = |r: &Row| r.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<u8>>();
        let mut wanted: Vec<Vec<u8>> = rows(&stock).into_iter().map(bytes).collect();
        let n = wanted.len();
        assert!(n > 200);
        // Search by the complement, so that the list searched for is not found.
        wanted.iter_mut().flatten().for_each(|b| *b = !*b);
        let holds = |b: &[u8]| {
            wanted.iter().any(|w| {
                b.len() >= w.len()
                    && b.windows(w.len())
                        .step_by(4)
                        .any(|v| v.iter().zip(w).all(|(x, y)| *x == !*y))
            })
        };
        assert!(live(holds) >= n);
        let faults = Faults {
            wrong: vec![6],
            silent: vec![5],
            late: vec![],
        };
        let t = cfg.trial(&orders, 2, stock, &faults, 0).unwrap();
        assert_eq!(t.stopped, None);
        assert_eq!(live(holds), 0);
        // A batch that stops erases as well.
        let stock = cfg.prepare(5, 2, &Adversary::default()).unwrap();
        assert!(live(holds) >= n);
        let faults = Faults {
            wrong: vec![4, 5, 6],
            ..Faults::default()
        };
        let t = cfg.trial(&orders, 2, stock, &faults, 0).unwrap();
        assert!(t.stopped.is_some());
        assert_eq!(live(holds), 0);
    }
    // Every block that was freed was zero when the system got it.
    assert_eq!(DIRTY.load(SeqCst), 0);
}
