import type { AnyEvent, MissionId, TaskId } from '@xlayer/contracts';
import {
  ledgerKey,
  type LedgerHolder,
  type MissionProjection,
  type ProjectionState,
  type TaskProjection,
} from '@xlayer/global-state';

function ensureMission(state: ProjectionState, missionId: MissionId): MissionProjection {
  let m = state.missions.get(missionId);
  if (!m) {
    m = { missionId, status: 'OPEN', tasks: new Map() };
    state.missions.set(missionId, m);
  }
  return m;
}

function ensureTask(state: ProjectionState, missionId: MissionId, taskId: TaskId): TaskProjection {
  const m = ensureMission(state, missionId);
  let t = m.tasks.get(taskId);
  if (!t) {
    t = {
      taskId,
      missionId,
      status: 'DRAFTED',
      highestFencingToken: 0,
      lastAttempt: 0,
      grantedClaims: [],
    };
    m.tasks.set(taskId, t);
  }
  return t;
}

function getTask(
  state: ProjectionState,
  missionId: MissionId,
  taskId: TaskId,
): TaskProjection | undefined {
  return state.missions.get(missionId)?.tasks.get(taskId);
}

function releaseLedger(state: ProjectionState, missionId: MissionId, leaseId: string): void {
  for (const [k, holders] of state.resourceLedger) {
    if (!k.startsWith(`${missionId} `)) continue;
    const kept = holders.filter((h) => h.leaseId !== leaseId);
    if (kept.length === 0) state.resourceLedger.delete(k);
    else state.resourceLedger.set(k, kept);
  }
}

/** Pure, deterministic fold of one committed event into the projection. Applying
 *  the whole log in order (from empty) reconstructs authoritative state — this is
 *  exactly what restart recovery does. */
export function applyEvent(state: ProjectionState, event: AnyEvent): void {
  const mission = event.missionId;
  switch (event.type) {
    case 'MissionOpened': {
      const m = ensureMission(state, mission);
      m.policy = event.payload.policy;
      m.status = 'OPEN';
      break;
    }
    case 'MissionCancelled': {
      ensureMission(state, mission).status = 'CANCELLED';
      break;
    }
    case 'MissionCompleted': {
      ensureMission(state, mission).status = 'COMPLETED';
      break;
    }
    case 'TaskAuthorized': {
      const task = event.payload.task;
      const t = ensureTask(state, mission, task.taskId);
      t.task = task;
      t.status = 'AUTHORIZED';
      t.blocked = undefined;
      break;
    }
    case 'TaskReady': {
      const t = ensureTask(state, mission, event.payload.taskId);
      if (t.status !== 'COMPLETED' && t.status !== 'CANCELLED') {
        t.status = 'READY';
        t.blocked = undefined;
      }
      break;
    }
    case 'TaskBlocked': {
      const t = ensureTask(state, mission, event.payload.taskId);
      t.status = 'BLOCKED';
      t.blocked = { reason: event.payload.reason, detail: event.payload.detail };
      // A block is a terminal-negative resolution of any pending ingress marker.
      t.pendingProposal = undefined;
      t.pendingFailure = undefined;
      break;
    }
    case 'LeaseGranted': {
      const p = event.payload;
      const t = ensureTask(state, mission, p.taskId);
      t.currentLease = {
        leaseId: p.leaseId,
        taskId: p.taskId,
        fencingToken: p.fencingToken,
        attempt: p.attempt,
        deadlineAt: p.deadlineAt,
        status: 'ACTIVE',
      };
      t.highestFencingToken = Math.max(t.highestFencingToken, p.fencingToken);
      t.lastAttempt = Math.max(t.lastAttempt, p.attempt);
      // A new attempt supersedes any ingress markers left by a prior attempt.
      t.pendingProposal = undefined;
      t.pendingFailure = undefined;
      break;
    }
    case 'DispatchGranted': {
      const p = event.payload;
      const t = ensureTask(state, mission, p.taskId);
      t.dispatch = { idempotencyKey: p.idempotencyKey, fencingToken: p.fencingToken };
      t.status = 'DISPATCH_GRANTED';
      break;
    }
    case 'LeaseExpired':
    case 'LeaseRevoked': {
      const p = event.payload;
      const t = getTask(state, mission, p.taskId);
      if (t?.currentLease && t.currentLease.leaseId === p.leaseId) {
        t.currentLease.status = event.type === 'LeaseExpired' ? 'EXPIRED' : 'REVOKED';
        t.currentLease = undefined;
        t.dispatch = undefined;
        t.pendingProposal = undefined;
        t.pendingFailure = undefined;
        if (t.status !== 'COMPLETED' && t.status !== 'FAILED' && t.status !== 'CANCELLED') {
          t.status = 'READY';
        }
      }
      break;
    }
    case 'ResourceClaimGranted': {
      const p = event.payload;
      for (const c of p.claims) {
        const key = ledgerKey(mission, c.key);
        const holders = state.resourceLedger.get(key) ?? [];
        const holder: LedgerHolder = { mode: c.mode, leaseId: p.leaseId, taskId: p.taskId };
        holders.push(holder);
        state.resourceLedger.set(key, holders);
      }
      const t = ensureTask(state, mission, p.taskId);
      t.grantedClaims = [...t.grantedClaims, ...p.claims];
      break;
    }
    case 'ResourceClaimReleased': {
      const p = event.payload;
      releaseLedger(state, mission, p.leaseId);
      const t = getTask(state, mission, p.taskId);
      if (t) t.grantedClaims = t.grantedClaims.filter((c) => !p.keys.includes(c.key));
      break;
    }
    case 'BarrierCohortGranted': {
      const p = event.payload;
      state.barriers.set(p.barrierId, {
        barrierId: p.barrierId,
        status: 'GRANTED',
        participants: p.participants,
        leaseIds: p.leaseIds,
      });
      break;
    }
    case 'BarrierReleased': {
      const b = state.barriers.get(event.payload.barrierId);
      if (b) b.status = 'RELEASED';
      break;
    }
    case 'BarrierCohortAborted': {
      const b = state.barriers.get(event.payload.barrierId);
      if (b) b.status = 'ABORTED';
      break;
    }
    case 'SolverProgress': {
      const p = event.payload;
      const t = getTask(state, mission, p.taskId);
      if (t?.currentLease && t.currentLease.fencingToken === p.fencingToken) {
        t.lastProgress = p.progress;
        if (t.status === 'DISPATCH_GRANTED') t.status = 'RUNNING';
      }
      break;
    }
    case 'SolverObservation': {
      // Reference-only observation; recorded implicitly via the event log.
      break;
    }
    case 'SolverProposal': {
      const p = event.payload;
      const t = getTask(state, mission, p.taskId);
      if (t) {
        // Recorded as PENDING only; NOT durable truth until the Coordinator
        // authorizes it via ProposalAccepted + control-plane commits.
        t.pendingProposal = {
          seq: event.seq,
          leaseId: p.leaseId,
          fencingToken: p.fencingToken,
          body: p.proposal,
        };
        if (t.currentLease && t.currentLease.fencingToken === p.fencingToken) {
          t.status = 'PROPOSED';
        }
      }
      break;
    }
    case 'SolverDebrief': {
      const p = event.payload;
      const t = getTask(state, mission, p.taskId);
      if (t) t.debrief = { evidence: p.evidence, invocation: p.invocation };
      break;
    }
    case 'SolverFailure': {
      const p = event.payload;
      const t = getTask(state, mission, p.taskId);
      if (t) {
        t.pendingFailure = {
          seq: event.seq,
          leaseId: p.leaseId,
          fencingToken: p.fencingToken,
          reason: p.reason,
          blockReason: p.blockReason,
        };
      }
      break;
    }
    case 'ProposalAccepted': {
      const t = getTask(state, mission, event.payload.taskId);
      if (t) {
        t.acceptedProposalSeq = event.payload.proposalSeq;
        t.pendingProposal = undefined;
      }
      break;
    }
    case 'ProposalRejected': {
      const t = getTask(state, mission, event.payload.taskId);
      if (t) t.pendingProposal = undefined;
      break;
    }
    case 'TaskCompleted': {
      const p = event.payload;
      const t = getTask(state, mission, p.taskId);
      if (t) {
        t.status = 'COMPLETED';
        if (t.currentLease && t.currentLease.leaseId === p.leaseId)
          t.currentLease.status = 'COMPLETED';
        t.currentLease = undefined;
        t.pendingProposal = undefined;
        t.pendingFailure = undefined;
      }
      break;
    }
    case 'TaskFailed': {
      const p = event.payload;
      const t = getTask(state, mission, p.taskId);
      if (t) {
        t.status = 'FAILED';
        if (t.currentLease) t.currentLease.status = 'REVOKED';
        t.currentLease = undefined;
        t.pendingFailure = undefined;
      }
      break;
    }
    case 'TaskCancelled': {
      const t = getTask(state, mission, event.payload.taskId);
      if (t) {
        t.status = 'CANCELLED';
        if (t.currentLease) t.currentLease.status = 'CANCELLED';
        t.currentLease = undefined;
        t.pendingProposal = undefined;
        t.pendingFailure = undefined;
      }
      break;
    }
    case 'GraphDelta':
    case 'WorldModelDelta':
    case 'CapabilityGranted':
    case 'ChainStep':
    case 'ValidatorVerdict':
    case 'ModelInvocationAudit':
    case 'ProjectionCheckpoint':
      // Control-plane/audit/lifecycle records with no additional projection state
      // needed for scheduling. Present in the log as durable truth.
      break;
  }
  state.lastSeq = Math.max(state.lastSeq, event.seq);
}
