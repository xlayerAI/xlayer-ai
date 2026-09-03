import type {
  ContextPackage,
  DebriefRequirement,
  EvidenceRequirement,
  Lease,
  ResolvedModelProfile,
  Task,
  TaskSpecialization,
} from '@xlayer/contracts';
import type { ExecutionIngress } from './ingress';
import type { AllowedInterfaces } from './interfaces';
import type { ModelInvocationPort } from './model';

/** Everything — and ONLY what — a fresh ephemeral Solver receives. Notably it does
 *  NOT include an Event Log write handle or any Coordinator authority. The Solver's
 *  sole write path is `ingress` (ingress events only), pre-bound to this task/lease. */
export interface SolverTaskPackage {
  readonly task: Task;
  readonly lease: Lease;
  readonly fencingToken: number;
  readonly attempt: number;
  readonly specialization: TaskSpecialization;
  readonly modelProfile: ResolvedModelProfile;
  readonly context: ContextPackage;
  readonly interfaces: AllowedInterfaces;
  readonly ingress: ExecutionIngress;
  readonly modelPort: ModelInvocationPort;
  readonly signal: AbortSignal;
  /** Barrier rendezvous gate. Resolves immediately for independent tasks; for a
   *  barrier participant it resolves ONLY after every cohort grant is durably
   *  committed and the supervisor issues the single release signal. A Solver must
   *  await this before entering its active experiment. */
  readonly awaitStart: () => Promise<void>;
  readonly idempotencyKey: string;
  readonly evidenceRequirements: readonly EvidenceRequirement[];
  readonly debriefRequirements: readonly DebriefRequirement[];
}
