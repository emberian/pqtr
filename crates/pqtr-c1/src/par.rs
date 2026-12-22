//! Independent work on several threads, with results in the order of the input.

use std::sync::atomic::{AtomicUsize, Ordering};

/// The number of threads this process may run at once.
pub fn available_threads() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get())
}

/// Run `f` on consecutive groups of `unit` items (the last may be shorter) on up to `threads`
/// threads, and return its results in the order of `items`.
///
/// The groups do not depend on `threads`, and each call of `f` sees one group only, so the
/// output is the same for every thread count. A thread takes the next group when it has
/// finished one; groups that cost less do not leave a thread idle.
pub fn map_chunks<T: Sync, R: Send>(
    items: &[T],
    unit: usize,
    threads: usize,
    f: impl Fn(&[T]) -> Vec<R> + Sync,
) -> Vec<R> {
    let groups: Vec<&[T]> = items.chunks(unit.max(1)).collect();
    let threads = threads.max(1).min(groups.len());
    if threads <= 1 {
        return groups.iter().flat_map(|g| f(g)).collect();
    }
    let next = AtomicUsize::new(0);
    let (f, groups_ref, next_ref) = (&f, &groups, &next);
    let finished: Vec<(usize, Vec<R>)> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..threads)
            .map(|_| {
                scope.spawn(move || {
                    let mut mine = Vec::new();
                    loop {
                        let g = next_ref.fetch_add(1, Ordering::Relaxed);
                        let Some(group) = groups_ref.get(g) else {
                            break;
                        };
                        mine.push((g, f(group)));
                    }
                    mine
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|w| w.join().expect("worker thread"))
            .collect()
    });
    let mut slots: Vec<Option<Vec<R>>> = groups.iter().map(|_| None).collect();
    for (g, results) in finished {
        slots[g] = Some(results);
    }
    slots
        .into_iter()
        .flat_map(|s| s.expect("every group ran"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn results_keep_the_order_of_the_input_for_any_thread_count() {
        let items: Vec<u64> = (0..103).collect();
        let want: Vec<u64> = items.iter().map(|x| x * x + 1).collect();
        for unit in [1usize, 4, 7, 200] {
            for threads in [0usize, 1, 2, 5, 64] {
                let got = map_chunks(&items, unit, threads, |group| {
                    assert!(group.len() <= unit);
                    group.iter().map(|x| x * x + 1).collect()
                });
                assert_eq!(got, want, "unit {unit}, threads {threads}");
            }
        }
        assert!(map_chunks(&[] as &[u64], 4, 8, |g| g.to_vec()).is_empty());
    }
}
