//! Delta-debugging trace shrinker: given a failing sequence of simulation events,
//! shrinks it deterministically to a minimal 1-minimal failing subsequence.

/// Shrinks `events` while `predicate(&candidate)` continues to return `true` (meaning "still fails").
/// Returns the minimal failing subsequence.
pub fn shrink_trace<T: Clone, F>(events: &[T], mut still_fails: F) -> Vec<T>
where
    F: FnMut(&[T]) -> bool,
{
    if events.is_empty() || !still_fails(events) {
        return events.to_vec();
    }

    let mut current = events.to_vec();
    let mut chunk_count = 2usize;

    while current.len() >= 2 {
        let chunk_size = current.len().div_ceil(chunk_count);
        let mut reduced = false;

        // Try removing each chunk of size `chunk_size`.
        let mut start = 0usize;
        while start < current.len() {
            let end = (start + chunk_size).min(current.len());
            if start == 0 && end == current.len() {
                break;
            }
            let mut candidate = Vec::with_capacity(current.len() - (end - start));
            candidate.extend_from_slice(&current[..start]);
            candidate.extend_from_slice(&current[end..]);
            if !candidate.is_empty() && still_fails(&candidate) {
                current = candidate;
                chunk_count = chunk_count.saturating_sub(1).max(2);
                reduced = true;
                break;
            }
            start = end;
        }

        if !reduced {
            if chunk_count >= current.len() {
                break;
            }
            chunk_count = (chunk_count * 2).min(current.len());
        }
    }

    current
}
