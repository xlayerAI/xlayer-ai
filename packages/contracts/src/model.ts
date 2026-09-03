import type { ModelCapability } from './generated/enums';

/** Provider-neutral per-task model requirement proposed by the LLM (additive to
 *  TaskDraft). No provider name ever appears here. */
export interface ModelProfileRequirement {
  /** Optional explicit profile id; if omitted the Coordinator resolves by capabilities. */
  readonly profileId?: string;
  readonly requiredCapabilities: readonly ModelCapability[];
  readonly minContextTokens?: number;
  readonly minOutputTokens?: number;
  /** Policy tags the task asks for; validated to be a subset of mission-permitted tags. */
  readonly policyTags?: readonly string[];
}

/** A registered, provider-neutral model profile descriptor. The mapping from a
 *  profileId to a concrete provider/model lives in the adapter layer, NEVER in
 *  Coordinator domain logic. */
export interface ModelProfileDescriptor {
  readonly profileId: string;
  readonly capabilities: readonly ModelCapability[];
  readonly contextLimit: number;
  readonly outputLimit: number;
  readonly policyTags: readonly string[];
}

/** The model allocation stamped onto a canonical Task after validation. */
export interface ResolvedModelProfile {
  readonly profileId: string;
  readonly capabilities: readonly ModelCapability[];
  readonly contextLimit: number;
  readonly outputLimit: number;
  readonly policyTags: readonly string[];
  /** Where the allocation came from: an explicit per-task requirement, or the
   *  mission-default compatibility migration for tasks without a profile. */
  readonly source: 'explicit' | 'mission-default-compat';
}

/** Recorded model-invocation outcome (audit). Provider/model are DATA fields for
 *  audit, never a branch condition and never carrying credential material. */
export interface ModelInvocationRecord {
  readonly provider: string;
  readonly model: string;
  readonly profileId: string;
  readonly usage: { readonly inputTokens: number; readonly outputTokens: number };
}
