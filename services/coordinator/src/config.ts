/** Deterministic operational limits. Strategy/decomposition is the LLM's job; this
 *  is purely the resource/authority envelope the Coordinator enforces. */
export interface CoordinatorConfig {
  /** Global cap on concurrently-dispatched Solver tasks across ALL missions. */
  readonly globalMaxConcurrent: number;
  /** Lease time-to-live in logical clock units. */
  readonly leaseTtl: number;
  /** Default per-mission cap used when a mission policy omits maxConcurrentTasks. */
  readonly defaultMissionMaxConcurrent: number;
}

export const DEFAULT_CONFIG: CoordinatorConfig = {
  globalMaxConcurrent: 8,
  leaseTtl: 1000,
  defaultMissionMaxConcurrent: 4,
};
