import type { ModelCapability, TaskStatus } from './generated/enums';
import type { MissionId, TaskId } from './ids';
import type { ModelProfileRequirement, ResolvedModelProfile } from './model';
import type { ResourceClaim } from './resource';
import type { BarrierMembership } from './barrier';

/** A named, capability-scoped interface handle the task is allowed to use. */
export interface InterfaceHandleRef {
  readonly id: string;
  readonly capability: string;
}

/** Validated specialization descriptor. The LLM proposes role/capabilities/
 *  interfaces; deterministic code validates them against mission authority. */
export interface TaskSpecialization {
  readonly role: string;
  readonly capabilities: readonly string[];
  readonly interfaces: readonly InterfaceHandleRef[];
}

export interface EvidenceRequirement {
  readonly kind: string;
  readonly description: string;
  readonly required: boolean;
}

export interface DebriefRequirement {
  readonly field: string;
  readonly description: string;
  readonly required: boolean;
}

/** What the model/LLM proposes. Ids are plain strings (unbranded) until the
 *  Coordinator authorizes and stamps them. Additive fields: modelRequirement,
 *  resourceClaims, barrier. */
export interface TaskDraft {
  readonly taskId?: string;
  readonly missionId: string;
  readonly intent: string;
  readonly specialization: TaskSpecialization;
  readonly resourceClaims: readonly ResourceClaim[];
  readonly modelRequirement?: ModelProfileRequirement;
  readonly dependsOn?: readonly string[];
  /** Barrier membership as proposed (plain string id; branded at authorization). */
  readonly barrier?: { readonly barrierId: string };
  readonly evidenceRequirements: readonly EvidenceRequirement[];
  readonly debriefRequirements: readonly DebriefRequirement[];
  /** Compatibility ONLY: legacy persisted tasks may carry raw resource keys with
   *  prefix conventions instead of typed claims. New model tasks must not use this. */
  readonly legacyResourceKeys?: readonly string[];
  /** Marks a draft loaded from an old persisted task so legacy inference is allowed. */
  readonly legacyPersisted?: boolean;
}

/** Freshness/authority stamp carried by a canonical Task. */
export interface TaskAuthority {
  readonly missionId: MissionId;
  readonly sandboxVersion: number;
  readonly targetVersion: number;
  readonly authorityEpoch: number;
}

/** The canonical, Coordinator-authorized Task. Only the Coordinator produces this. */
export interface Task {
  readonly taskId: TaskId;
  readonly missionId: MissionId;
  readonly intent: string;
  readonly status: TaskStatus;
  readonly specialization: TaskSpecialization;
  readonly resourceClaims: readonly ResourceClaim[];
  readonly dependsOn: readonly TaskId[];
  readonly barrier?: BarrierMembership;
  readonly authority: TaskAuthority;
  readonly modelAllocation: ResolvedModelProfile;
  readonly evidenceRequirements: readonly EvidenceRequirement[];
  readonly debriefRequirements: readonly DebriefRequirement[];
}

/** Mission-level policy: the deterministic ceilings the LLM proposals validate
 *  against. Provider-neutral throughout. */
export interface MissionPolicy {
  readonly allowedModelProfiles: readonly string[];
  readonly allowedModelCapabilities: readonly ModelCapability[];
  readonly allowedPolicyTags: readonly string[];
  readonly defaultModelProfileId: string;
  /** Per-mission concurrency ceiling (D: bounded same-mission concurrency). */
  readonly maxConcurrentTasks: number;
  /** Authority ceilings for resource claims. */
  readonly allowedResourceKeys?: readonly string[];
  readonly allowedWriteKeys?: readonly string[];
  /** Allowed interface handle ids the mission may grant to tasks. */
  readonly allowedInterfaces: readonly string[];
  readonly sandboxVersion: number;
  readonly targetVersion: number;
  readonly authorityEpoch: number;
}
