//! Bounded fan-out on scoped threads, for downloads that each wait on the network or a `gh`
//! process: no async runtime, and results in input order so reports stay deterministic.

use std::panic;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::thread;

/// How many downloads run at once. Arbitrary: enough to hide most of each request's latency,
/// few enough to stay polite to OSV and within GitHub's secondary rate limit, whose docs ask
/// for no more than 100 concurrent requests.
pub(crate) const DOWNLOADS: usize = 6;

/// Returns `f` of each item, in `items` order, running at most `workers` calls at once.
///
/// A panic in `f` is raised again here once every worker has stopped.
pub(crate) fn map<T: Sync, R: Send>(
    items: &[T],
    workers: usize,
    f: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let mut results: Vec<Option<R>> = items.iter().map(|_| None).collect();
    thread::scope(|scope| {
        let workers: Vec<_> = (0..workers.min(items.len()))
            .map(|_| {
                scope.spawn(|| {
                    let mut done = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(item) = items.get(i) else {
                            return done;
                        };
                        done.push((i, f(item)));
                    }
                })
            })
            .collect();
        for worker in workers {
            for (i, result) in worker.join().unwrap_or_else(|p| panic::resume_unwind(p)) {
                results[i] = Some(result);
            }
        }
    });
    results
        .into_iter()
        .map(|r| r.expect("each index is claimed by exactly one worker, which returns it"))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::time::Duration;

    use super::*;

    #[test]
    fn keeps_input_order_and_bounds_concurrency() {
        let running = Mutex::new((0_usize, 0_usize));
        let items: Vec<u64> = (0..40).collect();
        let out = map(&items, 4, |&n| {
            {
                let mut r = running.lock().unwrap();
                r.0 += 1;
                r.1 = r.1.max(r.0);
            }
            // Later items finish first, so completion order differs from input order.
            thread::sleep(Duration::from_millis(40 - n));
            running.lock().unwrap().0 -= 1;
            n * 2
        });
        assert_eq!(out, items.iter().map(|n| n * 2).collect::<Vec<_>>());
        let peak = running.lock().unwrap().1;
        assert_eq!(peak, 4, "four workers ran side by side, and never more");
    }

    #[test]
    fn handles_no_items_and_more_workers_than_items() {
        assert_eq!(
            map(&[] as &[u8], 4, |_| -> u8 { unreachable!() }),
            Vec::<u8>::new()
        );
        assert_eq!(map(&[1, 2], 8, |n| n + 1), [2, 3]);
        assert_eq!(map(&[1, 2, 3], 1, |n| n * 10), [10, 20, 30]);
    }

    #[test]
    #[should_panic(expected = "boom")]
    fn a_panic_reaches_the_caller() {
        map(&[1, 2, 3], 2, |&n| assert!(n != 2, "boom"));
    }
}
