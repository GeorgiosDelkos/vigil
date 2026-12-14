// How far a running review is, for its progress bar. Rust sends where its steps put it; while
// the agent runs, a step of no known length, the bar moves on with the popover's clock at the
// pace the last review set, so a review of two minutes does not sit at 5% for both of them.

import type { Status } from "./overview.ts";

export type Reviewing = Extract<Status, { state: "reviewing" }>;

/** Where the bar is, from 0 to 99, after `elapsed` of an `expected` run, both in seconds:
 * straight to 90 at the expected time, then closer to 99 the longer it runs, so a slow review
 * never looks finished. */
export function paced(elapsed: number, expected: number): number {
  const f = Math.max(0, elapsed) / Math.max(1, expected);
  const share = f <= 1 ? 0.9 * f : 0.9 + 0.09 * (1 - Math.exp(1 - f));
  return Math.min(99, share * 100);
}

/** How far `review` is at `now`, as a whole percent: its steps' percent, and while the agent
 * runs, the rest of the bar paced by the time since that step started. */
export function reviewPercent(review: Reviewing, now: Date): number {
  if (!review.open_ended) {
    return review.percent;
  }
  const elapsed = (now.getTime() - Date.parse(review.step_started)) / 1000;
  const rest = 100 - review.percent;
  return Math.floor(review.percent + (rest * paced(elapsed, review.expected_secs)) / 100);
}
