//! A tiny parallel map used by the scanner. Scoped threads keep the API
//! free of `'static` bounds.

use std::collections::VecDeque;
use std::sync::Mutex;

/// Apply `f` to every item on up to `workers` threads, preserving order.
/// Results are returned in the same order as `items`.
pub fn par_map<T, R, F>(items: Vec<T>, workers: usize, f: F) -> Vec<R>
where
    T: Send,
    R: Send,
    F: Fn(&T) -> R + Sync,
{
    let n = items.len();
    if n == 0 {
        return Vec::new();
    }
    let workers = workers.max(1).min(n);
    if workers == 1 {
        return items.iter().map(&f).collect();
    }
    let queue: Mutex<VecDeque<(usize, T)>> = Mutex::new(items.into_iter().enumerate().collect());
    let results: Mutex<Vec<(usize, R)>> = Mutex::new(Vec::with_capacity(n));
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| loop {
                let next = {
                    let mut q = match queue.lock() {
                        Ok(q) => q,
                        Err(_) => break,
                    };
                    q.pop_front()
                };
                match next {
                    Some((i, item)) => {
                        let r = f(&item);
                        if let Ok(mut res) = results.lock() {
                            res.push((i, r));
                        }
                    }
                    None => break,
                }
            });
        }
    });
    let mut out = results.into_inner().unwrap_or_default();
    out.sort_by_key(|(i, _)| *i);
    out.into_iter().map(|(_, r)| r).collect()
}

/// Default number of worker threads for scanning.
pub fn default_workers() -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).clamp(1, 16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_order() {
        let items: Vec<u64> = (0..1000).collect();
        let out = par_map(items.clone(), 8, |x| x * 2);
        assert_eq!(out, items.iter().map(|x| x * 2).collect::<Vec<_>>());
    }

    #[test]
    fn edge_cases() {
        assert!(par_map(Vec::<u8>::new(), 4, |x| *x).is_empty());
        assert_eq!(par_map(vec![1, 2, 3], 1, |x| *x + 1), vec![2, 3, 4]);
        assert_eq!(par_map(vec![1, 2, 3], 0, |x| *x + 1), vec![2, 3, 4]);
        assert_eq!(par_map(vec![7], 8, |x| *x), vec![7]);
    }

    #[test]
    fn workers_are_used() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let concurrent = AtomicUsize::new(0);
        let peak = AtomicUsize::new(0);
        let items: Vec<u64> = (0..64).collect();
        let out = par_map(items, 4, |x| {
            let c = concurrent.fetch_add(1, Ordering::SeqCst) + 1;
            peak.fetch_max(c, Ordering::SeqCst);
            std::thread::sleep(std::time::Duration::from_millis(2));
            concurrent.fetch_sub(1, Ordering::SeqCst);
            *x
        });
        assert_eq!(out.len(), 64);
        assert!(peak.load(Ordering::SeqCst) > 1);
    }
}
