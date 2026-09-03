import type {
  BlockReason,
  EvidenceRef,
  ModelInvocationRecord,
  SolverProposalBody,
} from '@xlayer/contracts';

/** The execution-ingress / proposal seam. A Solver receives an instance PRE-BOUND
 *  to its own task, lease and fencing token, so it can only post ingress events for
 *  its own attempt — never control-plane, validator, or another task's events. This
 *  is the only write path a Solver is given. */
export interface ExecutionIngress {
  observe(observation: unknown): void;
  progress(progress: number, note?: string): void;
  /** A completion proposal. NOT durable truth until the Coordinator reconciles. */
  proposal(body: SolverProposalBody): void;
  debrief(evidence: readonly EvidenceRef[], invocation?: ModelInvocationRecord): void;
  /** Honest failure (e.g. a required backend was unavailable). Never a fabricated
   *  success. */
  failure(reason: string, blockReason?: BlockReason): void;
}
