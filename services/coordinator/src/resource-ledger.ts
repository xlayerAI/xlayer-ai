import type { MissionId, ResourceClaim } from '@xlayer/contracts';
import { ledgerKey, type ProjectionState } from '@xlayer/global-state';

export type Grantability =
  { readonly ok: true } | { readonly ok: false; readonly conflictKey: string };

const GRANTABLE: Grantability = { ok: true };

/**
 * Reader/writer grantability for an INDEPENDENT task's claims against the current
 * durable ledger (Capability C semantics):
 *  - two SHARED_READ holders overlap;
 *  - an EXCLUSIVE_WRITE overlaps no reader or writer of the same key.
 * COORDINATED_BARRIER claims are never dispatched here — they go through the barrier
 * cohort admission path.
 */
export function claimsGrantable(
  state: ProjectionState,
  missionId: MissionId,
  claims: readonly ResourceClaim[],
): Grantability {
  for (const claim of claims) {
    const holders = state.resourceLedger.get(ledgerKey(missionId, claim.key)) ?? [];
    if (holders.length === 0) continue;
    if (claim.mode === 'SHARED_READ') {
      if (holders.some((h) => h.mode !== 'SHARED_READ'))
        return { ok: false, conflictKey: claim.key };
    } else {
      // EXCLUSIVE_WRITE or (defensively) COORDINATED_BARRIER: any holder conflicts.
      return { ok: false, conflictKey: claim.key };
    }
  }
  return GRANTABLE;
}

/** Grantability for a whole barrier cohort: the shared barrier key must be free of
 *  non-cohort holders, and each participant's other claims must be mutually and
 *  externally grantable. */
export function barrierCohortGrantable(
  state: ProjectionState,
  missionId: MissionId,
  barrierKey: string,
  participantClaims: readonly (readonly ResourceClaim[])[],
): Grantability {
  const barrierHolders = state.resourceLedger.get(ledgerKey(missionId, barrierKey)) ?? [];
  if (barrierHolders.length > 0) return { ok: false, conflictKey: barrierKey };

  // Non-barrier claims across the cohort must not collide with the ledger or with
  // each other on an exclusive key.
  const writeKeys = new Set<string>();
  const readKeys = new Set<string>();
  for (const claims of participantClaims) {
    const nonBarrier = claims.filter((c) => c.mode !== 'COORDINATED_BARRIER');
    const g = claimsGrantable(state, missionId, nonBarrier);
    if (!g.ok) return g;
    for (const c of nonBarrier) {
      if (c.mode === 'EXCLUSIVE_WRITE') {
        if (writeKeys.has(c.key) || readKeys.has(c.key)) return { ok: false, conflictKey: c.key };
        writeKeys.add(c.key);
      } else {
        if (writeKeys.has(c.key)) return { ok: false, conflictKey: c.key };
        readKeys.add(c.key);
      }
    }
  }
  return GRANTABLE;
}
