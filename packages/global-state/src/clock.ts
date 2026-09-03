/** Injected logical clock. Deterministic in tests (no Date.now, no sleeps). */
export interface Clock {
  now(): number;
}

/** A monotonic logical clock advanced explicitly. Used everywhere time matters
 *  (lease deadlines, release deadlines) so concurrency tests never rely on wall time. */
export class LogicalClock implements Clock {
  private t: number;
  constructor(start = 0) {
    this.t = start;
  }
  now(): number {
    return this.t;
  }
  advance(delta: number): number {
    if (delta < 0) throw new Error('logical clock cannot move backwards');
    this.t += delta;
    return this.t;
  }
  set(value: number): void {
    if (value < this.t) throw new Error('logical clock cannot move backwards');
    this.t = value;
  }
}
