import type { BarrierSpec, Lease, LeaseId, MissionId } from '@xlayer/contracts';
import type { Clock, ControlPlaneEventType, ScopedAppender } from '@xlayer/global-state';
import type { LeaseRecord, MissionProjection, TaskProjection } from '@xlayer/global-state';
import type { Projector } from '@xlayer/state-projector';
import type { Dispatcher } from './dispatch';
import type { Supervisor } from './supervisor';

function leaseFromRecord(missionId: MissionId, r: LeaseRecord): Lease {
  return {
    leaseId: r.leaseId,
    taskId: r.taskId,
    missionId,
    fencingToken: r.fencingToken,
    attempt: r.attempt,
    deadlineAt: r.deadlineAt,
  };
}

/**
 * Reconciliation performs Coordinator authorization SEPARATELY from Solver
 * execution. It consumes committed ingress events (proposals/failures), commits or
 * rejects them under fencing, expires stale leases, releases or aborts barrier
 * cohorts, and idempotently recovers orphaned dispatches after a restart. It never
 * awaits a Solver and never holds a mission lock across long-running work.
 */
export class Reconciler {
  constructor(
    private readonly projector: Projector,
    private readonly coord: ScopedAppender<ControlPlaneEventType>,
    private readonly supervisor: Supervisor,
    private readonly dispatcher: Dispatcher,
    private readonly clock: Clock,
    private readonly barriers: Map<string, BarrierSpec>,
  ) {}

  pass(): boolean {
    let changed = false;
    for (const mission of this.projector.get().missions.values()) {
      try {
        if (this.recover(mission)) changed = true;
        if (this.processResults(mission)) changed = true;
        if (this.handleExpiry(mission)) changed = true;
      } catch {
        // Mission isolation: never let one mission's reconciliation block others.
      }
    }
    if (this.releaseBarriers()) changed = true;
    return changed;
  }

  private releaseKeys(tp: TaskProjection): readonly string[] {
    return [...new Set(tp.grantedClaims.map((c) => c.key))];
  }

  private emitRelease(mission: MissionId, tp: TaskProjection, leaseId: LeaseId): void {
    const keys = this.releaseKeys(tp);
    if (keys.length > 0) {
      this.coord.append({
        missionId: mission,
        type: 'ResourceClaimReleased',
        at: this.clock.now(),
        payload: { taskId: tp.taskId, leaseId, keys },
      });
    }
  }

  /** Restart recovery: relaunch tasks whose durable dispatch grant exists but which
   *  have no live supervisor handle (crash after grant). Idempotent — no new durable
   *  grants are emitted, and the recomputed idempotency key dedupes any late result. */
  private recover(mission: MissionProjection): boolean {
    let changed = false;
    if (mission.status !== 'OPEN') return false;
    for (const tp of mission.tasks.values()) {
      const lease = tp.currentLease;
      if (!lease || lease.status !== 'ACTIVE' || !tp.task) continue;
      if (this.supervisor.has(lease.leaseId)) continue; // live handle already present
      if (tp.pendingProposal || tp.pendingFailure) continue; // result already in; let it commit
      const dispatched =
        tp.status === 'DISPATCH_GRANTED' || tp.status === 'RUNNING' || tp.status === 'PROPOSED';
      if (!dispatched) {
        // Torn/partial durable grant (a persisted log that committed LeaseGranted
        // but not DispatchGranted before a crash): an ACTIVE lease with no dispatch
        // and no live handle. Revoke + release so a clean, strictly-newer fenced
        // attempt can follow. (Cannot occur in the synchronous in-memory log, where
        // the grant triple is committed atomically before reconciliation resumes.)
        this.coord.append({
          missionId: mission.missionId,
          type: 'LeaseRevoked',
          at: this.clock.now(),
          payload: {
            taskId: tp.taskId,
            leaseId: lease.leaseId,
            fencingToken: lease.fencingToken,
            reason: 'torn-grant-recovery',
          },
        });
        this.emitRelease(mission.missionId, tp, lease.leaseId);
        changed = true;
        continue;
      }
      const barrierId = tp.task.barrier?.barrierId;
      const released = barrierId
        ? this.projector.get().barriers.get(barrierId)?.status === 'RELEASED'
        : false;
      this.dispatcher.relaunchExisting(tp.task, leaseFromRecord(mission.missionId, lease), {
        barrierId,
        released,
      });
      changed = true;
    }
    return changed;
  }

  private processResults(mission: MissionProjection): boolean {
    if (mission.status !== 'OPEN') return false;
    let changed = false;
    for (const tp of mission.tasks.values()) {
      if (tp.pendingProposal) {
        if (this.handleProposal(mission, tp)) changed = true;
      }
      if (tp.pendingFailure) {
        if (this.handleFailure(mission, tp)) changed = true;
      }
    }
    return changed;
  }

  private handleProposal(mission: MissionProjection, tp: TaskProjection): boolean {
    const pp = tp.pendingProposal!;
    const lease = tp.currentLease;
    const fresh =
      !!lease &&
      lease.status === 'ACTIVE' &&
      lease.leaseId === pp.leaseId &&
      lease.fencingToken === pp.fencingToken &&
      this.clock.now() <= lease.deadlineAt;

    if (!fresh) {
      // Late result from an expired/superseded/cancelled fence -> reject.
      this.coord.append({
        missionId: mission.missionId,
        type: 'ProposalRejected',
        at: this.clock.now(),
        payload: {
          taskId: tp.taskId,
          leaseId: pp.leaseId,
          proposalSeq: pp.seq,
          reason: 'stale-or-superseded-fence',
        },
      });
      return true;
    }

    // Deterministic content check: required evidence must be present.
    const requiresEvidence = (tp.task?.evidenceRequirements ?? []).some((r) => r.required);
    if (requiresEvidence && pp.body.evidence.length === 0) {
      this.coord.append({
        missionId: mission.missionId,
        type: 'ProposalRejected',
        at: this.clock.now(),
        payload: {
          taskId: tp.taskId,
          leaseId: lease.leaseId,
          proposalSeq: pp.seq,
          reason: 'missing-required-evidence',
        },
      });
      this.coord.append({
        missionId: mission.missionId,
        type: 'LeaseRevoked',
        at: this.clock.now(),
        payload: {
          taskId: tp.taskId,
          leaseId: lease.leaseId,
          fencingToken: lease.fencingToken,
          reason: 'proposal-rejected',
        },
      });
      this.emitRelease(mission.missionId, tp, lease.leaseId);
      this.coord.append({
        missionId: mission.missionId,
        type: 'TaskFailed',
        at: this.clock.now(),
        payload: { taskId: tp.taskId, leaseId: lease.leaseId, reason: 'missing-required-evidence' },
      });
      this.supervisor.abortLease(lease.leaseId);
      return true;
    }

    // Authorize and durably commit — only NOW does the proposal become truth.
    this.coord.append({
      missionId: mission.missionId,
      type: 'ProposalAccepted',
      at: this.clock.now(),
      payload: { taskId: tp.taskId, leaseId: lease.leaseId, proposalSeq: pp.seq },
    });
    if (pp.body.proposedDeltas !== undefined) {
      this.coord.append({
        missionId: mission.missionId,
        type: 'GraphDelta',
        at: this.clock.now(),
        payload: {
          taskId: tp.taskId,
          note: `committed from proposal ${pp.seq}`,
          data: pp.body.proposedDeltas,
        },
      });
    }
    if (tp.debrief?.invocation) {
      this.coord.append({
        missionId: mission.missionId,
        type: 'ModelInvocationAudit',
        at: this.clock.now(),
        payload: { taskId: tp.taskId, leaseId: lease.leaseId, record: tp.debrief.invocation },
      });
    }
    this.emitRelease(mission.missionId, tp, lease.leaseId);
    this.coord.append({
      missionId: mission.missionId,
      type: 'TaskCompleted',
      at: this.clock.now(),
      payload: { taskId: tp.taskId, leaseId: lease.leaseId },
    });
    this.supervisor.abortLease(lease.leaseId); // retire/release the Solver
    return true;
  }

  private handleFailure(mission: MissionProjection, tp: TaskProjection): boolean {
    const pf = tp.pendingFailure!;
    const lease = tp.currentLease;
    const fresh =
      !!lease &&
      lease.status === 'ACTIVE' &&
      lease.leaseId === pf.leaseId &&
      lease.fencingToken === pf.fencingToken;
    if (!fresh) return false; // stale failure from a superseded attempt -> ignore

    this.coord.append({
      missionId: mission.missionId,
      type: 'LeaseRevoked',
      at: this.clock.now(),
      payload: {
        taskId: tp.taskId,
        leaseId: lease.leaseId,
        fencingToken: lease.fencingToken,
        reason: pf.reason,
      },
    });
    this.emitRelease(mission.missionId, tp, lease.leaseId);
    if (pf.blockReason) {
      // Honest, recoverable block (e.g. backend unavailable) — never fabricated failure.
      this.coord.append({
        missionId: mission.missionId,
        type: 'TaskBlocked',
        at: this.clock.now(),
        payload: { taskId: tp.taskId, reason: pf.blockReason, detail: pf.reason },
      });
    } else {
      this.coord.append({
        missionId: mission.missionId,
        type: 'TaskFailed',
        at: this.clock.now(),
        payload: { taskId: tp.taskId, leaseId: lease.leaseId, reason: pf.reason },
      });
    }
    this.supervisor.abortLease(lease.leaseId);
    return true;
  }

  private handleExpiry(mission: MissionProjection): boolean {
    if (mission.status !== 'OPEN') return false;
    let changed = false;
    for (const tp of mission.tasks.values()) {
      const lease = tp.currentLease;
      if (!lease || lease.status !== 'ACTIVE') continue;
      // A pre-release barrier participant is governed by releaseBarriers; a released
      // one is independent (E.8) and gets normal lease-expiry recovery here.
      const bid = tp.task?.barrier?.barrierId;
      if (bid && this.projector.get().barriers.get(bid)?.status !== 'RELEASED') continue;
      if (this.clock.now() <= lease.deadlineAt) continue;
      // Lease expired: abort the old Solver and release, permitting a strictly-newer
      // fenced attempt on the next scheduling pass.
      this.supervisor.abortLease(lease.leaseId);
      this.coord.append({
        missionId: mission.missionId,
        type: 'LeaseExpired',
        at: this.clock.now(),
        payload: { taskId: tp.taskId, leaseId: lease.leaseId, fencingToken: lease.fencingToken },
      });
      this.emitRelease(mission.missionId, tp, lease.leaseId);
      changed = true;
    }
    return changed;
  }

  private releaseBarriers(): boolean {
    let changed = false;
    const state = this.projector.get();
    for (const spec of this.barriers.values()) {
      const bp = state.barriers.get(spec.barrierId);
      if (!bp || bp.status !== 'GRANTED') continue;
      const mission = state.missions.get(spec.missionId as MissionId);
      if (!mission) continue;

      let anyUnhealthy = false;
      let allArrived = true;
      for (const pid of spec.participants) {
        const tp = mission.tasks.get(pid);
        const lease = tp?.currentLease;
        const running = tp?.status === 'DISPATCH_GRANTED' || tp?.status === 'RUNNING';
        if (!tp || !lease || lease.status !== 'ACTIVE' || !running) {
          anyUnhealthy = true;
          break;
        }
        if (!this.supervisor.hasArrived(lease.leaseId)) allArrived = false;
      }

      const deadlinePassed = this.clock.now() > spec.releaseDeadlineAt;
      if (mission.status !== 'OPEN' || anyUnhealthy || deadlinePassed) {
        this.abortCohort(
          spec,
          anyUnhealthy
            ? 'participant-failed-before-release'
            : mission.status !== 'OPEN'
              ? 'mission-not-open'
              : 'release-deadline-passed',
        );
        changed = true;
        continue;
      }
      if (allArrived) {
        // Single supervisor-controlled release AFTER all grants durable and every
        // participant has reached the rendezvous.
        this.coord.append({
          missionId: spec.missionId as MissionId,
          type: 'BarrierReleased',
          at: this.clock.now(),
          payload: { barrierId: spec.barrierId },
        });
        this.supervisor.releaseBarrier(spec.barrierId);
        changed = true;
      }
    }
    return changed;
  }

  private abortCohort(spec: BarrierSpec, reason: string): void {
    const mission = this.projector.get().missions.get(spec.missionId as MissionId);
    this.coord.append({
      missionId: spec.missionId as MissionId,
      type: 'BarrierCohortAborted',
      at: this.clock.now(),
      payload: { barrierId: spec.barrierId, reason },
    });
    if (mission) {
      for (const pid of spec.participants) {
        const tp = mission.tasks.get(pid);
        const lease = tp?.currentLease;
        if (!tp || !lease || lease.status !== 'ACTIVE') continue;
        this.coord.append({
          missionId: spec.missionId as MissionId,
          type: 'LeaseRevoked',
          at: this.clock.now(),
          payload: {
            taskId: tp.taskId,
            leaseId: lease.leaseId,
            fencingToken: lease.fencingToken,
            reason: `barrier-abort:${reason}`,
          },
        });
        this.emitRelease(spec.missionId as MissionId, tp, lease.leaseId);
        this.coord.append({
          missionId: spec.missionId as MissionId,
          type: mission.status === 'CANCELLED' ? 'TaskCancelled' : 'TaskReady',
          at: this.clock.now(),
          payload:
            mission.status === 'CANCELLED'
              ? { taskId: tp.taskId, reason: `barrier-abort:${reason}` }
              : { taskId: tp.taskId },
        });
      }
    }
    this.supervisor.abortBarrier(spec.barrierId);
  }
}
