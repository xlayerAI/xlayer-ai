import {
  RESOURCE_KEY_RE,
  RESOURCE_MODES,
  ValidationError,
  inferLegacyClaim,
  type MissionPolicy,
  type ResourceClaim,
  type ResourceMode,
  type TaskDraft,
} from '@xlayer/contracts';

function keyWithinAuthority(key: string, allowed: readonly string[] | undefined): boolean {
  if (!allowed || allowed.length === 0) return true; // open authority
  return allowed.some((a) => key === a || key.startsWith(`${a}:`) || key.startsWith(`${a}/`));
}

/**
 * Typed resource-claim validation (Capability C). The LLM may propose claims;
 * deterministic code validates keys, modes, duplicates and authority ceilings, and
 * normalizes to canonical typed claims that flow to the scheduler and execution
 * package. Legacy prefix inference is permitted ONLY for old persisted tasks.
 */
export function validateResourceClaims(draft: TaskDraft, policy: MissionPolicy): ResourceClaim[] {
  let source: readonly ResourceClaim[];

  if (draft.resourceClaims.length > 0) {
    source = draft.resourceClaims;
  } else if (draft.legacyResourceKeys && draft.legacyResourceKeys.length > 0) {
    if (!draft.legacyPersisted) {
      throw new ValidationError(
        'new model-created tasks must use canonical typed resourceClaims, not legacy keys',
        'LEGACY_KEYS_ON_NEW_TASK',
      );
    }
    // Documented compatibility path for old persisted tasks only.
    source = draft.legacyResourceKeys.map(inferLegacyClaim);
  } else {
    source = [];
  }

  const seen = new Set<string>();
  const out: ResourceClaim[] = [];
  const barrierId = draft.barrier?.barrierId;

  for (const claim of source) {
    if (typeof claim.key !== 'string' || !RESOURCE_KEY_RE.test(claim.key)) {
      throw new ValidationError(
        `invalid resource key: ${JSON.stringify(claim.key)}`,
        'BAD_RESOURCE_KEY',
      );
    }
    if (!RESOURCE_MODES.includes(claim.mode as ResourceMode)) {
      throw new ValidationError(
        `invalid resource mode: ${JSON.stringify(claim.mode)}`,
        'BAD_RESOURCE_MODE',
      );
    }
    if (seen.has(claim.key)) {
      throw new ValidationError(`duplicate resource claim for key ${claim.key}`, 'DUPLICATE_CLAIM');
    }
    seen.add(claim.key);

    if (!keyWithinAuthority(claim.key, policy.allowedResourceKeys)) {
      throw new ValidationError(
        `resource key ${claim.key} is outside mission authority`,
        'RESOURCE_AUTHORITY',
      );
    }
    if (
      claim.mode === 'EXCLUSIVE_WRITE' &&
      !keyWithinAuthority(claim.key, policy.allowedWriteKeys)
    ) {
      throw new ValidationError(
        `EXCLUSIVE_WRITE on ${claim.key} exceeds mission write authority`,
        'WRITE_AUTHORITY_ESCALATION',
      );
    }
    if (claim.mode === 'COORDINATED_BARRIER') {
      const cohortBarrier = claim.barrierId ?? barrierId;
      if (!cohortBarrier) {
        throw new ValidationError(
          `COORDINATED_BARRIER claim on ${claim.key} requires barrier membership`,
          'BARRIER_MEMBERSHIP_REQUIRED',
        );
      }
      out.push({ key: claim.key, mode: claim.mode, barrierId: cohortBarrier });
      continue;
    }
    out.push({ key: claim.key, mode: claim.mode });
  }

  // A barrier participant must actually claim its barrier's rendezvous resource.
  if (barrierId && !out.some((c) => c.mode === 'COORDINATED_BARRIER')) {
    throw new ValidationError(
      `barrier participant must include a COORDINATED_BARRIER resource claim`,
      'BARRIER_CLAIM_MISSING',
    );
  }

  return out;
}
