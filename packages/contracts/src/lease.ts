import type { LeaseId, MissionId, TaskId } from './ids';

/** A durable authorization for exactly one attempt to execute a task. */
export interface Lease {
  readonly leaseId: LeaseId;
  readonly taskId: TaskId;
  readonly missionId: MissionId;
  /** Strictly increases with every new attempt for the task. */
  readonly fencingToken: number;
  readonly attempt: number;
  /** Logical deadline after which the lease may be expired and re-fenced. */
  readonly deadlineAt: number;
}

/** Durable dispatch grant that MUST be committed before any external side effect. */
export interface DispatchGrant {
  readonly taskId: TaskId;
  readonly leaseId: LeaseId;
  readonly fencingToken: number;
  readonly attempt: number;
  /** Stable idempotency key derived from mission/task/lease/attempt. */
  readonly idempotencyKey: string;
}

/** Stable idempotency key for an external execution request. Pure function of the
 *  durable coordinates, so a crash-replay recomputes the identical key. */
export function idempotencyKeyFor(
  mission: MissionId,
  task: TaskId,
  lease: LeaseId,
  attempt: number,
): string {
  return `${mission}::${task}::${lease}::${attempt}`;
}
