import {
  TaskBlockedError,
  ValidationError,
  type ModelCapability,
  type ModelProfileDescriptor,
  type ModelProfileRequirement,
  type MissionPolicy,
  type ResolvedModelProfile,
} from '@xlayer/contracts';
import type { ModelProfileRegistry } from '@xlayer/execution-ports';

function subset<T>(sub: readonly T[], of: readonly T[]): T | undefined {
  const set = new Set(of);
  for (const x of sub) if (!set.has(x)) return x;
  return undefined;
}

function fits(desc: ModelProfileDescriptor, req: ModelProfileRequirement): string | undefined {
  const missingCap = subset(req.requiredCapabilities, desc.capabilities);
  if (missingCap) return `profile ${desc.profileId} lacks capability ${missingCap}`;
  if (req.minContextTokens != null && desc.contextLimit < req.minContextTokens) {
    return `profile ${desc.profileId} context limit ${desc.contextLimit} < required ${req.minContextTokens}`;
  }
  if (req.minOutputTokens != null && desc.outputLimit < req.minOutputTokens) {
    return `profile ${desc.profileId} output limit ${desc.outputLimit} < required ${req.minOutputTokens}`;
  }
  return undefined;
}

/**
 * Per-task model allocation (Capability B). Provider-neutral throughout: it works
 * only with profile descriptors and mission policy, never a provider name. Throws
 * TaskBlockedError for a missing/incompatible profile (honest block, zero dispatch)
 * and ValidationError for an escalation attempt (rejected before dispatch).
 */
export function resolveModelProfile(
  requirement: ModelProfileRequirement | undefined,
  policy: MissionPolicy,
  registry: ModelProfileRegistry,
): ResolvedModelProfile {
  const permitted = new Set(policy.allowedModelProfiles);
  const allowedCaps = new Set<ModelCapability>(policy.allowedModelCapabilities);
  const allowedTags = new Set(policy.allowedPolicyTags);

  // Migration: no per-task requirement -> mission default, explicit compat marker.
  if (!requirement) {
    const desc = registry.get(policy.defaultModelProfileId);
    if (!desc) {
      throw new TaskBlockedError(
        'MODEL_PROFILE_MISSING',
        `mission default profile ${policy.defaultModelProfileId} is not registered`,
      );
    }
    return toResolved(desc, 'mission-default-compat');
  }

  // Escalation guard: a task may not request policy tags beyond the mission ceiling.
  if (requirement.policyTags) {
    const badTag = subset(requirement.policyTags, [...allowedTags]);
    if (badTag) {
      throw new ValidationError(
        `model policy tag escalation: ${badTag} not permitted by mission`,
        'MODEL_POLICY_ESCALATION',
      );
    }
  }
  // Escalation guard: required capabilities must be within what the mission permits.
  const badCap = subset(requirement.requiredCapabilities, [...allowedCaps]);
  if (badCap) {
    throw new ValidationError(
      `model capability escalation: ${badCap} not permitted by mission`,
      'MODEL_CAPABILITY_ESCALATION',
    );
  }

  const candidateIds = requirement.profileId
    ? [requirement.profileId]
    : policy.allowedModelProfiles;
  let lastReason = 'no permitted profile satisfies the requirement';

  for (const id of candidateIds) {
    const desc = registry.get(id);
    if (!desc) {
      lastReason = `profile ${id} is not registered`;
      if (requirement.profileId) throw new TaskBlockedError('MODEL_PROFILE_MISSING', lastReason);
      continue;
    }
    if (!permitted.has(id)) {
      lastReason = `profile ${id} is not permitted by mission policy`;
      if (requirement.profileId)
        throw new TaskBlockedError('MODEL_PROFILE_INCOMPATIBLE', lastReason);
      continue;
    }
    const badProfileTag = subset(desc.policyTags, [...allowedTags]);
    if (badProfileTag) {
      lastReason = `profile ${id} policy tag ${badProfileTag} exceeds mission ceiling`;
      if (requirement.profileId)
        throw new TaskBlockedError('MODEL_PROFILE_INCOMPATIBLE', lastReason);
      continue;
    }
    const misfit = fits(desc, requirement);
    if (misfit) {
      lastReason = misfit;
      if (requirement.profileId) throw new TaskBlockedError('MODEL_PROFILE_INCOMPATIBLE', misfit);
      continue;
    }
    return toResolved(desc, 'explicit');
  }

  throw new TaskBlockedError('MODEL_PROFILE_INCOMPATIBLE', lastReason);
}

function toResolved(
  desc: ModelProfileDescriptor,
  source: ResolvedModelProfile['source'],
): ResolvedModelProfile {
  return {
    profileId: desc.profileId,
    capabilities: desc.capabilities,
    contextLimit: desc.contextLimit,
    outputLimit: desc.outputLimit,
    policyTags: desc.policyTags,
    source,
  };
}
