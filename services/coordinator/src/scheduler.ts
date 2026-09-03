import type { BarrierSpec, Lease, MissionId, Task } from '@xlayer/contracts';
import type { Clock } from '@xlayer/global-state';
import type { MissionProjection, ProjectionState, TaskProjection } from '@xlayer/global-state';
import type { Projector } from '@xlayer/state-projector';
import type { CoordinatorConfig } from './config';
import type { Dispatcher } from './dispatch';
import { nextLease } from './leases';
import { barrierCohortGrantable, claimsGrantable } from './resource-ledger';

function authorityFresh(task: Task, mission: MissionProjection): boolean {
  const p = mission.policy;
  if (!p) return false;
  return (
    task.authority.sandboxVersion === p.sandboxVersion &&
    task.authority.targetVersion === p.targetVersion &&
    task.authority.authorityEpoch === p.authorityEpoch
  );
}

function depsSatisfied(tp: TaskProjection, mission: MissionProjection): boolean {
  if (!tp.task) return false;
  for (const dep of tp.task.dependsOn) {
    if (mission.tasks.get(dep)?.status !== 'COMPLETED') return false;
  }
  return true;
}

/** A task belongs to the barrier admission path only while its barrier has not yet
 *  been released. After release, per requirement E.8 the participant is independent
 *  (its own lease/fencing/evidence) and is scheduled like any other ready task. */
function isPendingBarrierParticipant(tp: TaskProjection, state: ProjectionState): boolean {
  const bid = tp.task?.barrier?.barrierId;
  if (!bid) return false;
  return state.barriers.get(bid)?.status !== 'RELEASED';
}

function readyForLease(tp: TaskProjection, mission: MissionProjection): boolean {
  return (
    tp.status === 'READY' &&
    !tp.currentLease &&
    !!tp.task &&
    authorityFresh(tp.task, mission) &&
    depsSatisfied(tp, mission)
  );
}

/**
 * Fair, bounded, non-blocking scheduler (Capability D). One pass:
 *  - admits eligible barrier cohorts atomically;
 *  - then dispatches independent ready tasks ROUND-ROBIN across missions, so no one
 *    mission can consume the entire global capacity indefinitely;
 *  - respects per-mission and global concurrency caps;
 *  - returns WITHOUT awaiting Solver completion.
 * A rotating cursor drives fairness across passes. Each mission's work is processed
 * inside a try/catch so a corrupt mission cannot block unrelated missions.
 */
export class Scheduler {
  private cursor = 0;

  constructor(
    private readonly projector: Projector,
    private readonly dispatcher: Dispatcher,
    private readonly config: CoordinatorConfig,
    private readonly clock: Clock,
    private readonly barriers: Map<string, BarrierSpec>,
  ) {}

  private missionCap(mission: MissionProjection): number {
    return mission.policy?.maxConcurrentTasks ?? this.config.defaultMissionMaxConcurrent;
  }

  private openMissions(): MissionProjection[] {
    const open: MissionProjection[] = [];
    for (const m of this.projector.get().missions.values()) if (m.status === 'OPEN') open.push(m);
    open.sort((a, b) => (a.missionId < b.missionId ? -1 : a.missionId > b.missionId ? 1 : 0));
    if (open.length === 0) return open;
    const start = this.cursor % open.length;
    return [...open.slice(start), ...open.slice(0, start)];
  }

  pass(): boolean {
    this.cursor++;
    const missions = this.openMissions();
    let changed = false;
    for (const mission of missions) {
      try {
        if (this.admitBarriers(mission)) changed = true;
      } catch {
        // Mission isolation: a corrupt/failing mission never blocks others.
      }
    }
    if (this.dispatchIndependents(missions)) changed = true;
    return changed;
  }

  private admitBarriers(mission: MissionProjection): boolean {
    let changed = false;
    const state = this.projector.get();
    for (const spec of this.barriers.values()) {
      if (spec.missionId !== mission.missionId) continue;
      if (state.barriers.get(spec.barrierId)) continue; // already granted/released/aborted
      if (spec.participantCount != null && spec.participantCount !== spec.participants.length)
        continue;
      if (this.clock.now() > spec.releaseDeadlineAt) continue; // deadline passed -> not admitted here

      const cohort: { task: Task; lease: Lease }[] = [];
      let allReady = true;
      for (const pid of spec.participants) {
        const tp = mission.tasks.get(pid);
        if (!tp || !readyForLease(tp, mission) || !tp.task) {
          allReady = false;
          break;
        }
        cohort.push({
          task: tp.task,
          lease: nextLease(mission.missionId, pid, tp, this.config, this.clock),
        });
      }
      if (!allReady) continue;

      const size = cohort.length;
      const missionActive = this.projector.activeCount(mission.missionId);
      const globalActive = this.projector.globalActiveCount();
      if (missionActive + size > this.missionCap(mission)) continue;
      if (globalActive + size > this.config.globalMaxConcurrent) continue;

      const grant = barrierCohortGrantable(
        state,
        mission.missionId,
        spec.requiredResourceKey,
        cohort.map((c) => c.task.resourceClaims),
      );
      if (!grant.ok) continue;

      // Admit the WHOLE cohort atomically, or none.
      this.dispatcher.dispatchBarrierCohort(spec.barrierId, mission.missionId, cohort);
      changed = true;
    }
    return changed;
  }

  private dispatchIndependents(missions: MissionProjection[]): boolean {
    let changed = false;
    // Build per-mission FIFO queues of eligible independent tasks (deterministic order).
    const queues = new Map<MissionId, TaskProjection[]>();
    const state = this.projector.get();
    for (const mission of missions) {
      const q = [...mission.tasks.values()]
        .filter((tp) => readyForLease(tp, mission) && !isPendingBarrierParticipant(tp, state))
        .sort((a, b) => (a.taskId < b.taskId ? -1 : a.taskId > b.taskId ? 1 : 0));
      queues.set(mission.missionId, q);
    }

    const corrupt = new Set<MissionId>();
    let progressed = true;
    while (progressed) {
      progressed = false;
      for (const mission of missions) {
        if (corrupt.has(mission.missionId)) continue; // isolate a failing mission
        if (this.projector.globalActiveCount() >= this.config.globalMaxConcurrent) return changed;
        if (this.projector.activeCount(mission.missionId) >= this.missionCap(mission)) continue;
        const q = queues.get(mission.missionId);
        if (!q || q.length === 0) continue;

        // Pop the first resource-grantable task (a resource conflict on one task must
        // not starve the mission's other independent tasks).
        const state = this.projector.get();
        let picked: TaskProjection | undefined;
        for (let i = 0; i < q.length; i++) {
          const cand = q[i]!;
          if (claimsGrantable(state, mission.missionId, cand.task!.resourceClaims).ok) {
            picked = cand;
            q.splice(i, 1);
            break;
          }
        }
        if (!picked || !picked.task) continue;

        try {
          const lease = nextLease(
            mission.missionId,
            picked.taskId,
            picked,
            this.config,
            this.clock,
          );
          this.dispatcher.dispatchIndependent(picked.task, lease);
          changed = true;
          progressed = true;
        } catch {
          // Mission isolation: a corrupt/failing mission is skipped for this pass and
          // never blocks unrelated missions from progressing.
          corrupt.add(mission.missionId);
        }
      }
    }
    return changed;
  }
}
