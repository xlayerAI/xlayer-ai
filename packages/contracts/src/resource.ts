import type { ResourceMode } from './generated/enums';

/** A typed resource claim proposed by the LLM on a TaskDraft and validated by the
 *  Coordinator. `key` names the shared resource; `mode` selects the concurrency
 *  discipline. COORDINATED_BARRIER claims additionally carry a barrierId grouping
 *  reference (a plain string; the canonical BarrierId is branded on the barrier
 *  spec itself). */
export interface ResourceClaim {
  readonly key: string;
  readonly mode: ResourceMode;
  readonly barrierId?: string;
}

/** A claim as durably granted by the scheduler against the ResourceLedger. */
export interface GrantedClaim {
  readonly key: string;
  readonly mode: ResourceMode;
}

export const RESOURCE_KEY_RE = /^[a-z0-9][a-z0-9._:/-]{0,199}$/i;

/** Compatibility for old persisted tasks only: infer a typed claim from a legacy
 *  resource-key prefix. New model-created tasks MUST use canonical typed claims. */
export function inferLegacyClaim(key: string): ResourceClaim {
  if (key.startsWith('rw:') || key.startsWith('write:')) {
    return { key, mode: 'EXCLUSIVE_WRITE' };
  }
  if (key.startsWith('barrier:')) {
    return { key, mode: 'COORDINATED_BARRIER' };
  }
  // default legacy reads
  return { key, mode: 'SHARED_READ' };
}

/** Reader/writer/barrier compatibility rule between two modes on the SAME key.
 *  Two SHARED_READ holders may overlap; every other combination conflicts. */
export function modesCompatible(a: ResourceMode, b: ResourceMode): boolean {
  return a === 'SHARED_READ' && b === 'SHARED_READ';
}
