import type {
  BlockReason,
  EvidenceRef,
  LeaseId,
  MissionId,
  ModelInvocationRecord,
  SolverProposalBody,
  TaskId,
} from '@xlayer/contracts';
import type { Clock, IngressEventType, ScopedAppender } from '@xlayer/global-state';
import type { ExecutionIngress } from '@xlayer/execution-ports';

export interface IngressBinding {
  readonly missionId: MissionId;
  readonly taskId: TaskId;
  readonly leaseId: LeaseId;
  readonly fencingToken: number;
  readonly attempt: number;
  readonly idempotencyKey: string;
}

/**
 * Concrete execution-ingress/proposal seam. Constructed by the Coordinator and
 * handed to a Solver PRE-BOUND to that Solver's task/lease/fence. It holds ONLY a
 * `ScopedAppender<IngressEventType>` (whose `append` closure bakes in the
 * `solver-ingress` actor and is refused by the Event Log for any non-ingress type)
 * and an `isClosed` predicate closure — **never a reference to the raw Event Log**.
 * A Solver therefore has no reachable path to append a control-plane/validator
 * event or spoof another task's identity, even by casting away TypeScript's
 * compile-time `private` (there is simply no log object to reach). Appends after
 * shutdown are dropped by the closed-log fence rather than throwing into aborted
 * Solver code.
 */
export class EventLogIngress implements ExecutionIngress {
  constructor(
    private readonly appender: ScopedAppender<IngressEventType>,
    private readonly isClosed: () => boolean,
    private readonly clock: Clock,
    private readonly binding: IngressBinding,
  ) {}

  private base() {
    return {
      taskId: this.binding.taskId,
      leaseId: this.binding.leaseId,
      fencingToken: this.binding.fencingToken,
    };
  }

  observe(observation: unknown): void {
    if (this.isClosed()) return;
    this.appender.append({
      missionId: this.binding.missionId,
      type: 'SolverObservation',
      at: this.clock.now(),
      payload: { ...this.base(), observation },
    });
  }

  progress(progress: number, note?: string): void {
    if (this.isClosed()) return;
    this.appender.append({
      missionId: this.binding.missionId,
      type: 'SolverProgress',
      at: this.clock.now(),
      payload: { ...this.base(), progress, note },
    });
  }

  proposal(body: SolverProposalBody): void {
    if (this.isClosed()) return;
    this.appender.append({
      missionId: this.binding.missionId,
      type: 'SolverProposal',
      at: this.clock.now(),
      idempotencyKey: `${this.binding.idempotencyKey}#proposal`,
      payload: {
        ...this.base(),
        attempt: this.binding.attempt,
        idempotencyKey: this.binding.idempotencyKey,
        proposal: body,
      },
    });
  }

  debrief(evidence: readonly EvidenceRef[], invocation?: ModelInvocationRecord): void {
    if (this.isClosed()) return;
    this.appender.append({
      missionId: this.binding.missionId,
      type: 'SolverDebrief',
      at: this.clock.now(),
      idempotencyKey: `${this.binding.idempotencyKey}#debrief`,
      payload: { ...this.base(), evidence, invocation },
    });
  }

  failure(reason: string, blockReason?: BlockReason): void {
    if (this.isClosed()) return;
    this.appender.append({
      missionId: this.binding.missionId,
      type: 'SolverFailure',
      at: this.clock.now(),
      payload: { ...this.base(), reason, blockReason },
    });
  }
}
