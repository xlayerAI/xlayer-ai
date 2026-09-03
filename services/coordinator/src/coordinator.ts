import {
  ValidationError,
  barrierId as toBarrierId,
  missionId as toMissionId,
  taskId as toTaskId,
  RESOURCE_KEY_RE,
  type BarrierSpec,
  type MissionId,
  type MissionPolicy,
  type TaskDraft,
  type TaskId,
} from '@xlayer/contracts';
import {
  EventLog,
  type Clock,
  type ControlPlaneEventType,
  type IngressEventType,
  type ScopedAppender,
} from '@xlayer/global-state';
import { Projector } from '@xlayer/state-projector';
import { ContextBuilder } from '@xlayer/context-builder';
import type {
  AllowedInterfaceBackends,
  ModelInvocationPort,
  ModelProfileRegistry,
  SolverFactory,
} from '@xlayer/execution-ports';
import { DEFAULT_CONFIG, type CoordinatorConfig } from './config';
import { DraftAuthorizer, type AuthorizeResult } from './draft-authorizer';
import { Dispatcher } from './dispatch';
import { Reconciler } from './reconcile';
import { Scheduler } from './scheduler';
import { Supervisor } from './supervisor';

export interface CoordinatorDeps {
  readonly clock: Clock;
  readonly profileRegistry: ModelProfileRegistry;
  readonly modelPort: ModelInvocationPort;
  readonly solverFactory: SolverFactory;
  readonly log?: EventLog;
  readonly config?: Partial<CoordinatorConfig>;
  readonly contextBuilder?: ContextBuilder;
  readonly interfaceBackends?: AllowedInterfaceBackends;
}

/**
 * The Coordinator: the single authority for durable mission decisions. It authorizes
 * drafts, dispatches leases to fresh ephemeral Solvers, and reconciles their ingress
 * events — but never executes strategic task work itself and never holds a mission
 * lock while awaiting a Solver. Durable truth is the Event Log + projections; the
 * in-process supervisor holds only live handles.
 */
export class Coordinator {
  readonly log: EventLog;
  readonly projector: Projector;
  private readonly clock: Clock;
  private readonly config: CoordinatorConfig;
  private readonly coord: ScopedAppender<ControlPlaneEventType>;
  private readonly supervisor = new Supervisor();
  private readonly authorizer: DraftAuthorizer;
  private readonly scheduler: Scheduler;
  private readonly reconciler: Reconciler;
  private readonly barriers = new Map<string, BarrierSpec>();
  private readonly taskCounters = new Map<MissionId, number>();
  private reconciling = false;
  private closed = false;

  constructor(deps: CoordinatorDeps) {
    this.log = deps.log ?? new EventLog();
    this.clock = deps.clock;
    this.config = { ...DEFAULT_CONFIG, ...deps.config };
    this.projector = new Projector(this.log);
    this.projector.attach();
    this.coord = this.log.appenderFor('coordinator');
    const ingress: ScopedAppender<IngressEventType> = this.log.appenderFor('solver-ingress');
    this.authorizer = new DraftAuthorizer(deps.profileRegistry);

    const dispatcher = new Dispatcher({
      log: this.log,
      coord: this.coord,
      ingress,
      clock: this.clock,
      config: this.config,
      contextBuilder: deps.contextBuilder ?? new ContextBuilder(),
      modelPort: deps.modelPort,
      solverFactory: deps.solverFactory,
      supervisor: this.supervisor,
      interfaceBackends: deps.interfaceBackends ?? {},
    });
    this.scheduler = new Scheduler(
      this.projector,
      dispatcher,
      this.config,
      this.clock,
      this.barriers,
    );
    this.reconciler = new Reconciler(
      this.projector,
      this.coord,
      this.supervisor,
      dispatcher,
      this.clock,
      this.barriers,
    );
  }

  // ---- Mission / task authoring -------------------------------------------

  openMission(id: string, policy: MissionPolicy): MissionId {
    const mission = toMissionId(id);
    this.coord.append({
      missionId: mission,
      type: 'MissionOpened',
      at: this.clock.now(),
      payload: { policy },
    });
    return mission;
  }

  private allocateTaskId(mission: MissionId, proposed?: string): TaskId {
    if (proposed) return toTaskId(proposed);
    const existing = this.projector.mission(mission)?.tasks.size ?? 0;
    let n = Math.max(this.taskCounters.get(mission) ?? 0, existing);
    let id = toTaskId(`${mission}-t${n + 1}`);
    while (this.projector.task(mission, id)) {
      n += 1;
      id = toTaskId(`${mission}-t${n + 1}`);
    }
    this.taskCounters.set(mission, n + 1);
    return id;
  }

  /** Authorize a model-proposed draft. Workers/Solvers propose; only this path turns
   *  a draft into a durable authorized (or honestly blocked) Task. Malformed or
   *  escalating drafts are rejected (throw) before any dispatch. */
  submitDraft(draft: TaskDraft): AuthorizeResult {
    const mission = toMissionId(draft.missionId);
    const m = this.projector.mission(mission);
    if (!m || m.status !== 'OPEN' || !m.policy) {
      throw new ValidationError(`mission ${mission} is not open`, 'MISSION_NOT_OPEN');
    }
    const result = this.authorizer.authorize(draft, mission, m.policy, (p) =>
      this.allocateTaskId(mission, p),
    );
    if (result.kind === 'authorized') {
      this.coord.append({
        missionId: mission,
        type: 'TaskAuthorized',
        at: this.clock.now(),
        payload: { task: result.task },
      });
      this.coord.append({
        missionId: mission,
        type: 'TaskReady',
        at: this.clock.now(),
        payload: { taskId: result.task.taskId },
      });
    } else {
      this.coord.append({
        missionId: mission,
        type: 'TaskBlocked',
        at: this.clock.now(),
        payload: { taskId: result.taskId, reason: result.reason, detail: result.detail },
      });
    }
    return result;
  }

  /** Declare a barrier cohort. Deterministic validation of the additive barrier
   *  contract; deeper readiness/authority checks happen atomically at admission. */
  declareBarrier(spec: BarrierSpec): void {
    if (spec.participants.length === 0) {
      throw new ValidationError('barrier requires at least one participant', 'BARRIER_EMPTY');
    }
    if (spec.participantCount != null && spec.participantCount !== spec.participants.length) {
      throw new ValidationError('barrier participantCount mismatch', 'BARRIER_COUNT');
    }
    if (new Set(spec.participants).size !== spec.participants.length) {
      throw new ValidationError('barrier has duplicate participants', 'BARRIER_DUP');
    }
    if (!RESOURCE_KEY_RE.test(spec.requiredResourceKey)) {
      throw new ValidationError('barrier requiredResourceKey is invalid', 'BARRIER_KEY');
    }
    this.barriers.set(spec.barrierId, {
      ...spec,
      barrierId: toBarrierId(spec.barrierId),
      participants: spec.participants.map((p) => toTaskId(p)),
    });
  }

  // ---- Lifecycle ----------------------------------------------------------

  cancelMission(id: string, reason?: string): void {
    const mission = toMissionId(id);
    const m = this.projector.mission(mission);
    if (!m || m.status !== 'OPEN') return;
    this.coord.append({
      missionId: mission,
      type: 'MissionCancelled',
      at: this.clock.now(),
      payload: { reason },
    });
    for (const tp of m.tasks.values()) {
      if (tp.status === 'COMPLETED' || tp.status === 'FAILED' || tp.status === 'CANCELLED')
        continue;
      const lease = tp.currentLease;
      if (lease && lease.status === 'ACTIVE') {
        this.coord.append({
          missionId: mission,
          type: 'LeaseRevoked',
          at: this.clock.now(),
          payload: {
            taskId: tp.taskId,
            leaseId: lease.leaseId,
            fencingToken: lease.fencingToken,
            reason: 'mission-cancelled',
          },
        });
        const keys = [...new Set(tp.grantedClaims.map((c) => c.key))];
        if (keys.length > 0) {
          this.coord.append({
            missionId: mission,
            type: 'ResourceClaimReleased',
            at: this.clock.now(),
            payload: { taskId: tp.taskId, leaseId: lease.leaseId, keys },
          });
        }
      }
      this.coord.append({
        missionId: mission,
        type: 'TaskCancelled',
        at: this.clock.now(),
        payload: { taskId: tp.taskId, reason },
      });
    }
    // Abort every active Solver for this mission; durable truth already recorded.
    this.supervisor.abortMission(mission);
    this.reconcile(); // abort any granted barrier cohorts for the mission
  }

  /** Shutdown: abort all supervised work and fence the log so no post-close append
   *  can occur. Late Solver ingress is dropped by the closed-log guard. */
  shutdown(): void {
    if (this.closed) return;
    this.closed = true;
    this.supervisor.abortAll();
    this.log.close();
  }

  // ---- Reconciliation drive ----------------------------------------------

  /** Run reconciliation + scheduling to a synchronous fixpoint. Never awaits a
   *  Solver. Safe to call repeatedly (idempotent). */
  reconcile(): boolean {
    if (this.closed || this.reconciling) return false;
    this.reconciling = true;
    let any = false;
    let guard = 0;
    try {
      let changed = true;
      while (changed && guard++ < 100_000) {
        changed = false;
        if (this.reconciler.pass()) changed = true;
        if (this.scheduler.pass()) changed = true;
        if (changed) any = true;
      }
    } finally {
      this.reconciling = false;
    }
    return any;
  }

  /**
   * Drive the system to quiescence deterministically. Alternates synchronous
   * reconciliation with a FULL drain of the microtask queue (a `setImmediate`
   * event-loop boundary — NOT a timed sleep) so any launched Solver that is not
   * blocked on a caller-controlled gate completes its resume chain and posts its
   * committed ingress events, which wake the next reconciliation. Terminates when a
   * full drain produces no new committed event (every Solver is blocked on a
   * caller-controlled gate, or all work is done).
   */
  async settle(): Promise<void> {
    let guard = 0;
    for (;;) {
      this.reconcile();
      const before = this.log.lastSeq;
      await new Promise<void>((resolve) => setImmediate(resolve));
      this.reconcile();
      if (this.log.lastSeq === before) break;
      if (guard++ > 1_000_000) break;
    }
  }

  // ---- Read helpers -------------------------------------------------------

  taskState(missionId: string, taskIdStr: string) {
    return this.projector.task(toMissionId(missionId), toTaskId(taskIdStr));
  }

  missionState(missionId: string) {
    return this.projector.mission(toMissionId(missionId));
  }

  activeLeaseIds(): readonly string[] {
    return this.supervisor.activeLeaseIds();
  }
}
