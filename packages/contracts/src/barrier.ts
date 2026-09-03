import type { BarrierFailureMode } from './generated/enums';
import type { BarrierId, TaskId } from './ids';

/** Membership marker placed on a TaskDraft/Task that participates in a barrier. */
export interface BarrierMembership {
  readonly barrierId: BarrierId;
}

/** The additive barrier contract: a genuine multi-task rendezvous, not an
 *  exclusive-lock alias. All participants are admitted atomically and released by
 *  a single supervisor-controlled start signal. */
export interface BarrierSpec {
  readonly barrierId: BarrierId;
  readonly missionId: string;
  /** Exact participant task ids that must all be admitted together. */
  readonly participants: readonly TaskId[];
  /** Optional explicit participant count check (must equal participants.length). */
  readonly participantCount?: number;
  /** Shared release deadline (logical time); the cohort must be released before it. */
  readonly releaseDeadlineAt: number;
  /** The COORDINATED_BARRIER resource key the whole cohort rendezvous on. */
  readonly requiredResourceKey: string;
  readonly onFailure: BarrierFailureMode;
}
