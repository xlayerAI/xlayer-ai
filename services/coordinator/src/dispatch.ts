import {
  idempotencyKeyFor,
  type BarrierId,
  type GrantedClaim,
  type Lease,
  type LeaseId,
  type MissionId,
  type Task,
} from '@xlayer/contracts';
import type {
  Clock,
  ControlPlaneEventType,
  EventLog,
  IngressEventType,
  ScopedAppender,
} from '@xlayer/global-state';
import {
  DefaultAllowedInterfaces,
  type AllowedInterfaceBackends,
  type ModelInvocationPort,
  type SolverFactory,
  type SolverTaskPackage,
} from '@xlayer/execution-ports';
import type { ContextBuilder } from '@xlayer/context-builder';
import type { CoordinatorConfig } from './config';
import { EventLogIngress } from './ingress-seam';
import type { Supervisor } from './supervisor';

export interface DispatcherDeps {
  readonly log: EventLog;
  readonly coord: ScopedAppender<ControlPlaneEventType>;
  readonly ingress: ScopedAppender<IngressEventType>;
  readonly clock: Clock;
  readonly config: CoordinatorConfig;
  readonly contextBuilder: ContextBuilder;
  readonly modelPort: ModelInvocationPort;
  readonly solverFactory: SolverFactory;
  readonly supervisor: Supervisor;
  readonly interfaceBackends: AllowedInterfaceBackends;
}

/**
 * Emits durable dispatch grants and launches ephemeral Solvers. The durable intent
 * (LeaseGranted + ResourceClaimGranted + DispatchGranted, and for barriers
 * BarrierCohortGranted + BarrierReleased) is ALWAYS committed to the Event Log
 * before the external side effect (the Solver launch), which is deferred to a
 * microtask. The Coordinator dispatches leases to fresh Solvers; it never executes
 * strategic task work itself.
 */
export class Dispatcher {
  constructor(private readonly d: DispatcherDeps) {}

  private claimsOf(task: Task): GrantedClaim[] {
    return task.resourceClaims.map((c) => ({ key: c.key, mode: c.mode }));
  }

  private emitGrants(task: Task, lease: Lease): string {
    const idempotencyKey = idempotencyKeyFor(
      task.missionId,
      task.taskId,
      lease.leaseId,
      lease.attempt,
    );
    this.d.coord.append({
      missionId: task.missionId,
      type: 'LeaseGranted',
      at: this.d.clock.now(),
      payload: {
        taskId: task.taskId,
        leaseId: lease.leaseId,
        fencingToken: lease.fencingToken,
        attempt: lease.attempt,
        deadlineAt: lease.deadlineAt,
      },
    });
    this.d.coord.append({
      missionId: task.missionId,
      type: 'ResourceClaimGranted',
      at: this.d.clock.now(),
      payload: { taskId: task.taskId, leaseId: lease.leaseId, claims: this.claimsOf(task) },
    });
    this.d.coord.append({
      missionId: task.missionId,
      type: 'DispatchGranted',
      at: this.d.clock.now(),
      idempotencyKey: `${idempotencyKey}#dispatch`,
      payload: {
        taskId: task.taskId,
        leaseId: lease.leaseId,
        fencingToken: lease.fencingToken,
        attempt: lease.attempt,
        idempotencyKey,
        modelProfileId: task.modelAllocation.profileId,
      },
    });
    return idempotencyKey;
  }

  /** Build the package and launch a fresh Solver as a deferred microtask (external
   *  side effect AFTER durable grant). */
  private launch(
    task: Task,
    lease: Lease,
    idempotencyKey: string,
    awaitStart: () => Promise<void>,
    signal: AbortSignal,
  ): void {
    const grantedInterfaceIds = task.specialization.interfaces.map((i) => i.id);
    // The seam receives ONLY the ingress-scoped appender and a closed-check closure —
    // never the raw Event Log — so a Solver has no reachable path to forge events.
    const log = this.d.log;
    const ingressSeam = new EventLogIngress(this.d.ingress, () => log.isClosed(), this.d.clock, {
      missionId: task.missionId,
      taskId: task.taskId,
      leaseId: lease.leaseId,
      fencingToken: lease.fencingToken,
      attempt: lease.attempt,
      idempotencyKey,
    });
    const pkg: SolverTaskPackage = {
      task,
      lease,
      fencingToken: lease.fencingToken,
      attempt: lease.attempt,
      specialization: task.specialization,
      modelProfile: task.modelAllocation,
      context: this.d.contextBuilder.build(task),
      interfaces: new DefaultAllowedInterfaces(grantedInterfaceIds, this.d.interfaceBackends),
      ingress: ingressSeam,
      modelPort: this.d.modelPort,
      signal,
      awaitStart,
      idempotencyKey,
      evidenceRequirements: task.evidenceRequirements,
      debriefRequirements: task.debriefRequirements,
    };
    const solver = this.d.solverFactory.create(pkg);
    this.d.supervisor.attachSolver(lease.leaseId, solver);
    // External side effect deferred to a microtask; durable grant already committed.
    const done = Promise.resolve().then(() => solver.run());
    this.d.supervisor.setDone(
      lease.leaseId,
      done.catch(() => undefined),
    );
  }

  /** Dispatch one independent task: durable grants, then launch. Assumes the caller
   *  has already verified eligibility, resource grantability and concurrency slots. */
  dispatchIndependent(task: Task, lease: Lease): void {
    const idempotencyKey = this.emitGrants(task, lease);
    const { signal, gate } = this.d.supervisor.reserve(lease.leaseId, task.taskId, task.missionId);
    // Independent task: no rendezvous, open the gate immediately.
    this.d.supervisor.openGate(lease.leaseId);
    this.launch(task, lease, idempotencyKey, () => gate.promise, signal);
  }

  /** Dispatch a whole barrier cohort atomically: commit ALL grants + cohort grant,
   *  THEN issue the single release signal, THEN launch every participant. No
   *  participant's start gate opens until every grant is durably committed. */
  dispatchBarrierCohort(
    barrierId: BarrierId,
    missionId: MissionId,
    cohort: readonly { task: Task; lease: Lease }[],
  ): void {
    const reserved: {
      leaseId: LeaseId;
      signal: AbortSignal;
      task: Task;
      lease: Lease;
      idem: string;
    }[] = [];
    // 1. Emit durable grants and reserve supervision slots (gates CLOSED) for every
    //    participant. No gate opens here — participants will rendezvous first.
    for (const { task, lease } of cohort) {
      const idem = this.emitGrants(task, lease);
      const { signal } = this.d.supervisor.reserve(
        lease.leaseId,
        task.taskId,
        missionId,
        barrierId,
      );
      reserved.push({ leaseId: lease.leaseId, signal, task, lease, idem });
    }
    // 2. Durably commit the cohort grant. All grants are now committed BEFORE any
    //    participant can enter its active experiment (gates remain closed until the
    //    Coordinator's separate release step opens them).
    this.d.coord.append({
      missionId,
      type: 'BarrierCohortGranted',
      at: this.d.clock.now(),
      payload: {
        barrierId,
        participants: cohort.map((c) => c.task.taskId),
        leaseIds: cohort.map((c) => c.lease.leaseId),
      },
    });
    // 3. Launch every participant. Each runs up to the rendezvous (awaitStart ->
    //    supervisor.arrive) and blocks until the Coordinator releases the cohort.
    for (const r of reserved) {
      this.launch(r.task, r.lease, r.idem, () => this.d.supervisor.arrive(r.leaseId), r.signal);
    }
  }

  /** Restart recovery: relaunch a task that has a durable DISPATCH_GRANTED lease but
   *  no live supervisor handle, WITHOUT emitting new durable grants (idempotent). */
  relaunchExisting(
    task: Task,
    lease: Lease,
    opts: { barrierId?: BarrierId; released?: boolean } = {},
  ): void {
    const idempotencyKey = idempotencyKeyFor(
      task.missionId,
      task.taskId,
      lease.leaseId,
      lease.attempt,
    );
    const { signal, gate } = this.d.supervisor.reserve(
      lease.leaseId,
      task.taskId,
      task.missionId,
      opts.barrierId,
    );
    if (!opts.barrierId) {
      this.d.supervisor.openGate(lease.leaseId);
      this.launch(task, lease, idempotencyKey, () => gate.promise, signal);
    } else {
      if (opts.released) this.d.supervisor.releaseBarrier(opts.barrierId);
      this.launch(
        task,
        lease,
        idempotencyKey,
        () => this.d.supervisor.arrive(lease.leaseId),
        signal,
      );
    }
  }
}
