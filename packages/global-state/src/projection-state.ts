import type {
  BarrierId,
  EvidenceRef,
  GrantedClaim,
  LeaseId,
  MissionId,
  MissionPolicy,
  ModelInvocationRecord,
  ResourceMode,
  SolverProposalBody,
  Task,
  TaskId,
  TaskStatus,
  BlockReason,
} from '@xlayer/contracts';

export type LeaseStatus = 'ACTIVE' | 'EXPIRED' | 'REVOKED' | 'COMPLETED' | 'CANCELLED';

export interface LeaseRecord {
  readonly leaseId: LeaseId;
  readonly taskId: TaskId;
  readonly fencingToken: number;
  readonly attempt: number;
  readonly deadlineAt: number;
  status: LeaseStatus;
}

export interface PendingProposal {
  readonly seq: number;
  readonly leaseId: LeaseId;
  readonly fencingToken: number;
  readonly body: SolverProposalBody;
}

export interface PendingFailure {
  readonly seq: number;
  readonly leaseId: LeaseId;
  readonly fencingToken: number;
  readonly reason: string;
  readonly blockReason?: BlockReason;
}

export interface TaskProjection {
  readonly taskId: TaskId;
  readonly missionId: MissionId;
  status: TaskStatus;
  task?: Task;
  currentLease?: LeaseRecord;
  highestFencingToken: number;
  lastAttempt: number;
  grantedClaims: GrantedClaim[];
  dispatch?: { readonly idempotencyKey: string; readonly fencingToken: number };
  blocked?: { readonly reason: BlockReason; readonly detail: string };
  pendingProposal?: PendingProposal;
  pendingFailure?: PendingFailure;
  acceptedProposalSeq?: number;
  debrief?: {
    readonly evidence: readonly EvidenceRef[];
    readonly invocation?: ModelInvocationRecord;
  };
  lastProgress?: number;
}

export type MissionStatus = 'OPEN' | 'CANCELLED' | 'COMPLETED';

export interface MissionProjection {
  readonly missionId: MissionId;
  status: MissionStatus;
  policy?: MissionPolicy;
  readonly tasks: Map<TaskId, TaskProjection>;
}

export interface LedgerHolder {
  readonly mode: ResourceMode;
  readonly leaseId: LeaseId;
  readonly taskId: TaskId;
}

export type BarrierStatus = 'GRANTED' | 'RELEASED' | 'ABORTED';

export interface BarrierProjection {
  readonly barrierId: BarrierId;
  status: BarrierStatus;
  readonly participants: readonly TaskId[];
  readonly leaseIds: readonly LeaseId[];
}

/** The full canonical projection derived by folding the Event Log. Authoritative
 *  read-model; rebuilt from the log on restart, never treated as recovery truth
 *  in isolation. */
export interface ProjectionState {
  readonly missions: Map<MissionId, MissionProjection>;
  /** Namespaced (`missionId<space>key`) -> active holders. Enables per-key
   *  reader/writer semantics while preserving mission isolation. */
  readonly resourceLedger: Map<string, LedgerHolder[]>;
  readonly barriers: Map<BarrierId, BarrierProjection>;
  lastSeq: number;
}

export function emptyProjection(): ProjectionState {
  return { missions: new Map(), resourceLedger: new Map(), barriers: new Map(), lastSeq: 0 };
}

export function ledgerKey(missionId: MissionId, key: string): string {
  // Space is disallowed in both id and resource-key grammars, so it is a safe,
  // collision-free namespace delimiter that preserves mission isolation.
  return `${missionId} ${key}`;
}

const TERMINAL: ReadonlySet<TaskStatus> = new Set<TaskStatus>(['COMPLETED', 'FAILED', 'CANCELLED']);

export function isTerminal(status: TaskStatus): boolean {
  return TERMINAL.has(status);
}

/** A task counts against concurrency while it holds an active dispatched lease. */
export function isActive(t: TaskProjection): boolean {
  return (
    !!t.currentLease &&
    t.currentLease.status === 'ACTIVE' &&
    (t.status === 'DISPATCH_GRANTED' || t.status === 'RUNNING' || t.status === 'PROPOSED')
  );
}
