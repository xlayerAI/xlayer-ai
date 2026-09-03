/** A promise whose settlement is controlled externally. The backbone of
 *  deterministic concurrency tests (controlled blocking) and of the barrier start
 *  gate — never a sleep or timing guess. */
export class Deferred<T = void> {
  readonly promise: Promise<T>;
  private resolveFn!: (value: T | PromiseLike<T>) => void;
  private rejectFn!: (reason?: unknown) => void;
  private settledFlag = false;

  constructor() {
    this.promise = new Promise<T>((resolve, reject) => {
      this.resolveFn = resolve;
      this.rejectFn = reject;
    });
  }

  get settled(): boolean {
    return this.settledFlag;
  }

  resolve(value: T | PromiseLike<T>): void {
    if (this.settledFlag) return;
    this.settledFlag = true;
    this.resolveFn(value);
  }

  reject(reason?: unknown): void {
    if (this.settledFlag) return;
    this.settledFlag = true;
    this.rejectFn(reason);
  }
}

/** An already-resolved gate (used for non-barrier tasks: no rendezvous wait). */
export function openGate(): Promise<void> {
  return Promise.resolve();
}
