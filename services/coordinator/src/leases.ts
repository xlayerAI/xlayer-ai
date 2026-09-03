import { leaseId as toLeaseId, type Lease, type MissionId, type TaskId } from '@xlayer/contracts';
import type { Clock } from '@xlayer/global-state';
import type { TaskProjection } from '@xlayer/global-state';
import type { CoordinatorConfig } from './config';

/** Compute the next lease for a task. Attempt and fencing token are derived from the
 *  projection (folded from the durable log), so a new attempt ALWAYS uses a strictly
 *  higher fencing token than any prior attempt — even across a restart. */
export function nextLease(
  missionId: MissionId,
  taskId: TaskId,
  proj: TaskProjection,
  config: CoordinatorConfig,
  clock: Clock,
): Lease {
  const attempt = proj.lastAttempt + 1;
  const fencingToken = proj.highestFencingToken + 1;
  return {
    leaseId: toLeaseId(`${taskId}:a${attempt}`),
    taskId,
    missionId,
    fencingToken,
    attempt,
    deadlineAt: clock.now() + config.leaseTtl,
  };
}
