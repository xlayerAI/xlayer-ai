import type { BarrierId, LeaseId, MissionId, TaskId } from '@xlayer/contracts';
import { Deferred } from '@xlayer/global-state';
import type { Solver } from '@xlayer/execution-ports';

interface SupervisedEntry {
  readonly leaseId: LeaseId;
  readonly taskId: TaskId;
  readonly missionId: MissionId;
  readonly barrierId?: BarrierId;
  readonly controller: AbortController;
  readonly gate: Deferred<void>;
  arrived: boolean;
  solver?: Solver;
  done?: Promise<void>;
}

/**
 * In-process supervisor. Holds ONLY live Solver handles, their AbortControllers,
 * barrier start-gates and arrival marks. It is explicitly NOT durable truth —
 * durable truth is the Event Log. Everything here is reconstructable by
 * re-dispatching from the projection after a restart; nothing here is a source of
 * recovery authority.
 */
export class Supervisor {
  private readonly entries = new Map<LeaseId, SupervisedEntry>();
  /** Woken when a barrier participant arrives at the rendezvous, so the Coordinator
   *  can re-evaluate whether the cohort may be released. */
  onArrival?: () => void;

  reserve(
    leaseId: LeaseId,
    taskId: TaskId,
    missionId: MissionId,
    barrierId?: BarrierId,
  ): {
    signal: AbortSignal;
    gate: Deferred<void>;
  } {
    const controller = new AbortController();
    const gate = new Deferred<void>();
    this.entries.set(leaseId, {
      leaseId,
      taskId,
      missionId,
      barrierId,
      controller,
      gate,
      arrived: false,
    });
    return { signal: controller.signal, gate };
  }

  attachSolver(leaseId: LeaseId, solver: Solver): void {
    const e = this.entries.get(leaseId);
    if (e) e.solver = solver;
  }

  setDone(leaseId: LeaseId, done: Promise<void>): void {
    const e = this.entries.get(leaseId);
    if (e) e.done = done;
  }

  has(leaseId: LeaseId): boolean {
    return this.entries.has(leaseId);
  }

  activeLeaseIds(): LeaseId[] {
    return [...this.entries.keys()];
  }

  /** A barrier participant announces it has reached the rendezvous, then awaits the
   *  shared release gate. Genuine multi-task rendezvous: no participant proceeds past
   *  here until the Coordinator opens the gate. */
  arrive(leaseId: LeaseId): Promise<void> {
    const e = this.entries.get(leaseId);
    if (!e) return Promise.resolve();
    e.arrived = true;
    this.onArrival?.();
    return e.gate.promise;
  }

  hasArrived(leaseId: LeaseId): boolean {
    return this.entries.get(leaseId)?.arrived ?? false;
  }

  /** Open a single independent task's start gate (no rendezvous). */
  openGate(leaseId: LeaseId): void {
    this.entries.get(leaseId)?.gate.resolve();
  }

  /** The single supervisor-controlled release signal for a barrier cohort: opens
   *  every participant's start gate at once. Called ONLY after all cohort grants are
   *  durably committed and every participant has arrived. */
  releaseBarrier(barrierId: BarrierId): void {
    for (const e of this.entries.values()) if (e.barrierId === barrierId) e.gate.resolve();
  }

  private abortEntry(e: SupervisedEntry): void {
    e.controller.abort();
    // Unblock any gate wait so aborted Solvers do not hang on the rendezvous.
    e.gate.resolve();
    this.entries.delete(e.leaseId);
  }

  abortLease(leaseId: LeaseId): void {
    const e = this.entries.get(leaseId);
    if (e) this.abortEntry(e);
  }

  abortBarrier(barrierId: BarrierId): void {
    for (const e of [...this.entries.values()]) if (e.barrierId === barrierId) this.abortEntry(e);
  }

  abortMission(missionId: MissionId): void {
    for (const e of [...this.entries.values()]) if (e.missionId === missionId) this.abortEntry(e);
  }

  abortAll(): void {
    for (const e of [...this.entries.values()]) this.abortEntry(e);
  }

  /** Await all in-flight solver completions (used by shutdown to drain). */
  async drain(): Promise<void> {
    const dones = [...this.entries.values()]
      .map((e) => e.done)
      .filter((d): d is Promise<void> => !!d);
    await Promise.allSettled(dones);
  }
}
