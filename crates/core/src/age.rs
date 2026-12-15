//! How old a cached or recorded answer may be and still be used.

use jiff::SignedDuration;
use jiff::Timestamp;

/// A week: how long a cache stands in for a source that cannot be asked (NVD's per-product
/// CVEs, the KEV catalog), and how long an agent's answer is reused for unchanged input
/// ([`MAX_REUSE_AGE`]). Arbitrary: long enough to ride out an outage or a quiet week, short
/// enough that a gap shows and an answer is renewed.
pub(crate) const WEEK: SignedDuration = SignedDuration::from_hours(24 * 7);

/// How long after an agent judged a sweep's bundle, or a review agent decided an item, its
/// answer may be reused for an unchanged one; after that the agent is asked again. Unchanged
/// input does not mean an unchanged answer: the sweep agent may read files outside the bundle,
/// and an agent CLI's defaults change with its version, which no record shows. A daily sweep
/// still runs the agent once a week per unchanged target.
pub(crate) const MAX_REUSE_AGE: SignedDuration = WEEK;

/// Whether `at` is less than `span` before `now`. A time after `now` is not: its age is
/// unknown, and trusting it would last as long as the clock error.
pub(crate) fn within(at: Timestamp, now: Timestamp, span: SignedDuration) -> bool {
    let age = now.duration_since(at);
    age >= SignedDuration::ZERO && age < span
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn within_ends_at_the_span_and_never_starts_in_the_future() {
        let now = Timestamp::now();
        let second = SignedDuration::from_secs(1);
        assert!(within(now, now, WEEK));
        assert!(within(now - WEEK + second, now, WEEK));
        assert!(!within(now - WEEK, now, WEEK));
        assert!(!within(now + second, now, WEEK));
    }
}
