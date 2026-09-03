import type { ActorKind, BlockReason, EventCategory } from './generated/enums';
import { EVENT_CATALOG, type EventType } from './generated/event-catalog';
import type { BarrierId, LeaseId, MissionId, TaskId } from './ids';
import type { GrantedClaim } from './resource';
import type { MissionPolicy, Task } from './task';
import type { ModelInvocationRecord } from './model';

/** A reference-only evidence pointer (never inlined payload blobs). */
export interface EvidenceRef {
  readonly id: string;
  readonly kind: string;
  readonly ref: string;
  readonly digest?: string;
}

/** What a Solver proposes on completion. NOT durable truth until the Coordinator
 *  reconciles and commits it. */
export interface SolverProposalBody {
  readonly kind: string;
  readonly summary: string;
  readonly evidence: readonly EvidenceRef[];
  /** Opaque proposed deltas — the Coordinator validates before any commit. */
  readonly proposedDeltas?: unknown;
}

export interface EventPayloadMap {
  MissionOpened: { readonly policy: MissionPolicy };
  MissionCancelled: { readonly reason?: string };
  MissionCompleted: { readonly summary?: string };

  TaskAuthorized: { readonly task: Task };
  TaskBlocked: { readonly taskId: TaskId; readonly reason: BlockReason; readonly detail: string };
  TaskReady: { readonly taskId: TaskId };

  LeaseGranted: {
    readonly taskId: TaskId;
    readonly leaseId: LeaseId;
    readonly fencingToken: number;
    readonly attempt: number;
    readonly deadlineAt: number;
  };
  LeaseExpired: {
    readonly taskId: TaskId;
    readonly leaseId: LeaseId;
    readonly fencingToken: number;
  };
  LeaseRevoked: {
    readonly taskId: TaskId;
    readonly leaseId: LeaseId;
    readonly fencingToken: number;
    readonly reason: string;
  };

  ResourceClaimGranted: {
    readonly taskId: TaskId;
    readonly leaseId: LeaseId;
    readonly claims: readonly GrantedClaim[];
  };
  ResourceClaimReleased: {
    readonly taskId: TaskId;
    readonly leaseId: LeaseId;
    readonly keys: readonly string[];
  };

  DispatchGranted: {
    readonly taskId: TaskId;
    readonly leaseId: LeaseId;
    readonly fencingToken: number;
    readonly attempt: number;
    readonly idempotencyKey: string;
    readonly modelProfileId: string;
  };

  BarrierCohortGranted: {
    readonly barrierId: BarrierId;
    readonly participants: readonly TaskId[];
    readonly leaseIds: readonly LeaseId[];
  };
  BarrierReleased: { readonly barrierId: BarrierId };
  BarrierCohortAborted: { readonly barrierId: BarrierId; readonly reason: string };

  ProposalAccepted: {
    readonly taskId: TaskId;
    readonly leaseId: LeaseId;
    readonly proposalSeq: number;
  };
  ProposalRejected: {
    readonly taskId: TaskId;
    readonly leaseId: LeaseId;
    readonly proposalSeq: number;
    readonly reason: string;
  };

  TaskCompleted: { readonly taskId: TaskId; readonly leaseId: LeaseId };
  TaskFailed: { readonly taskId: TaskId; readonly leaseId: LeaseId; readonly reason: string };
  TaskCancelled: { readonly taskId: TaskId; readonly reason?: string };

  GraphDelta: { readonly taskId?: TaskId; readonly note: string; readonly data?: unknown };
  WorldModelDelta: { readonly taskId?: TaskId; readonly note: string; readonly data?: unknown };
  CapabilityGranted: { readonly taskId?: TaskId; readonly capability: string };
  ChainStep: { readonly taskId?: TaskId; readonly step: string };
  ValidatorVerdict: { readonly taskId: TaskId; readonly verdict: string; readonly note?: string };

  SolverObservation: {
    readonly taskId: TaskId;
    readonly leaseId: LeaseId;
    readonly fencingToken: number;
    readonly observation: unknown;
  };
  SolverProgress: {
    readonly taskId: TaskId;
    readonly leaseId: LeaseId;
    readonly fencingToken: number;
    readonly progress: number;
    readonly note?: string;
  };
  SolverProposal: {
    readonly taskId: TaskId;
    readonly leaseId: LeaseId;
    readonly fencingToken: number;
    readonly attempt: number;
    readonly idempotencyKey: string;
    readonly proposal: SolverProposalBody;
  };
  SolverDebrief: {
    readonly taskId: TaskId;
    readonly leaseId: LeaseId;
    readonly fencingToken: number;
    readonly evidence: readonly EvidenceRef[];
    readonly invocation?: ModelInvocationRecord;
  };
  SolverFailure: {
    readonly taskId: TaskId;
    readonly leaseId: LeaseId;
    readonly fencingToken: number;
    readonly reason: string;
    readonly blockReason?: BlockReason;
  };

  ModelInvocationAudit: {
    readonly taskId: TaskId;
    readonly leaseId: LeaseId;
    readonly record: ModelInvocationRecord;
  };

  ProjectionCheckpoint: { readonly seq: number };
}

/** Compile-time guarantee: every catalog event type has a payload shape. */
export type _AllEventTypesHavePayloads = EventType extends keyof EventPayloadMap ? true : never;
const _assertPayloadCoverage: _AllEventTypesHavePayloads = true;
void _assertPayloadCoverage;

/** A durable, committed event. `seq` is the global monotonic order assigned by the
 *  Event Log; `at` is a logical timestamp supplied by the injected clock. */
export interface EventEnvelope<T extends EventType = EventType> {
  readonly seq: number;
  readonly missionId: MissionId;
  readonly type: T;
  readonly actor: ActorKind;
  readonly category: EventCategory;
  readonly at: number;
  readonly idempotencyKey?: string;
  readonly payload: EventPayloadMap[T];
}

/** An append request before the log assigns seq/actor/category. */
export interface AppendRequest<T extends EventType = EventType> {
  readonly missionId: MissionId;
  readonly type: T;
  readonly payload: EventPayloadMap[T];
  readonly at: number;
  readonly idempotencyKey?: string;
}

export type AnyEvent = { [T in EventType]: EventEnvelope<T> }[EventType];

export function requiredActorFor(type: EventType): ActorKind {
  return EVENT_CATALOG[type].actor;
}
