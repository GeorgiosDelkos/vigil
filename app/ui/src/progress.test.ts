import { describe, expect, it } from "vitest";

import { paced, reviewPercent, type Reviewing } from "./progress.ts";

const start = "2026-12-14T10:00:00Z";
const at = (seconds: number) => new Date(Date.parse(start) + seconds * 1000);

function review(changes: Partial<Reviewing> = {}): Reviewing {
  return {
    state: "reviewing",
    step: "claude is reviewing 25 items",
    percent: 5,
    open_ended: true,
    expected_secs: 100,
    stopping: false,
    started: start,
    step_started: start,
    ...changes,
  };
}

describe("a review's progress", () => {
  it("runs straight to 90 by the expected time, then creeps towards 99 and never past it", () => {
    expect(paced(0, 100)).toBe(0);
    expect(paced(50, 100)).toBeCloseTo(45);
    expect(paced(100, 100)).toBeCloseTo(90);
    expect(paced(200, 100)).toBeGreaterThan(95);
    expect(paced(10_000, 100)).toBeLessThanOrEqual(99);
    expect(paced(-5, 100)).toBe(0);
    expect(paced(5, 0)).toBeLessThanOrEqual(99);
  });

  it("moves on from its step's percent while the agent runs, and stays put otherwise", () => {
    expect(reviewPercent(review(), at(0))).toBe(5);
    expect(reviewPercent(review(), at(50))).toBe(47);
    expect(reviewPercent(review(), at(100))).toBe(90);
    expect(reviewPercent(review({ open_ended: false, percent: 0 }), at(500))).toBe(0);
    // The agent's second try, given its problems, starts at 60.
    expect(reviewPercent(review({ percent: 60 }), at(0))).toBe(60);
  });
});
