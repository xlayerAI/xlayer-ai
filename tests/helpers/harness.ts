import { Deferred, type Clock } from '@xlayer/global-state';
import type {
  ModelCapability,
  ModelProfileDescriptor,
  MissionPolicy,
  ResourceClaim,
  TaskDraft,
} from '@xlayer/contracts';
import type {
  AllowedInterfaceBackends,
  ModelInvocationRequest,
  ModelProvider,
  SolverFactory,
  SolverTaskPackage,
} from '@xlayer/execution-ports';
import { DefaultSolverFactory } from '@xlayer/solver';
import {
  composeCoordinatorService,
  defaultMissionPolicy,
  DEFAULT_PROFILES,
  type ComposedService,
} from '@xlayer/coordinator-service';

/** Records every SolverTaskPackage the Coordinator dispatches, then delegates to the
 *  real production Solver runtime. Lets tests assert exactly what reached a Solver. */
export class CapturingSolverFactory implements SolverFactory {
  readonly packages: SolverTaskPackage[] = [];
  private readonly inner = new DefaultSolverFactory();
  create(pkg: SolverTaskPackage) {
    this.packages.push(pkg);
    return this.inner.create(pkg);
  }
}

const ALL_CAPS: ModelCapability[] = [
  'text-generation',
  'tool-use',
  'vision',
  'long-context',
  'reasoning',
  'code',
];

/**
 * A test double of the production ModelProvider interface with fully controlled,
 * deterministic blocking — no sleeps, no timing guesses. Each invocation registers
 * its arrival and blocks on a caller-controlled gate. Tests assert exact concurrency
 * by waiting for N invocations to arrive, then releasing them.
 */
export class ControlledProvider implements ModelProvider {
  readonly providerId: string;
  readonly model: string;
  readonly capabilities: readonly ModelCapability[] = ALL_CAPS;
  private isAvailable = true;
  private gate = new Deferred<void>();
  private inflight = 0;
  entered = 0;
  completed = 0;
  readonly seenProfiles: string[] = [];
  private arrivalWaiters: Array<{ n: number; d: Deferred<void> }> = [];

  constructor(id = 'controlled', model = 'controlled-model') {
    this.providerId = id;
    this.model = model;
  }

  setAvailable(v: boolean): void {
    this.isAvailable = v;
  }

  available(): boolean {
    return this.isAvailable;
  }

  /** Number of invocations currently blocked inside generate(). */
  get inFlight(): number {
    return this.inflight;
  }

  async generate(req: ModelInvocationRequest): Promise<{
    text: string;
    usage: { inputTokens: number; outputTokens: number };
  }> {
    this.entered += 1;
    this.inflight += 1;
    this.seenProfiles.push(req.profileId);
    this.resolveArrivals();
    try {
      await this.raceAbort(this.gate.promise, req.signal);
    } finally {
      this.inflight -= 1;
    }
    this.completed += 1;
    const text = `ok:${req.prompt.length}`;
    return { text, usage: { inputTokens: Math.ceil(req.prompt.length / 4), outputTokens: 4 } };
  }

  /** Release every blocked invocation and let future ones pass immediately. */
  releaseAll(): void {
    this.gate.resolve();
  }

  /** Reset the gate so subsequent invocations block again (after a releaseAll). */
  reblock(): void {
    if (this.gate.settled) this.gate = new Deferred<void>();
  }

  /** Resolves once at least n invocations have arrived inside generate(). */
  untilEntered(n: number): Promise<void> {
    if (this.entered >= n) return Promise.resolve();
    const d = new Deferred<void>();
    this.arrivalWaiters.push({ n, d });
    return d.promise;
  }

  private resolveArrivals(): void {
    this.arrivalWaiters = this.arrivalWaiters.filter((w) => {
      if (this.entered >= w.n) {
        w.d.resolve();
        return false;
      }
      return true;
    });
  }

  private async raceAbort(p: Promise<void>, signal?: AbortSignal): Promise<void> {
    if (!signal) return p;
    if (signal.aborted) throw new Error('aborted');
    return new Promise<void>((resolve, reject) => {
      const onAbort = () => reject(new Error('aborted'));
      signal.addEventListener('abort', onAbort, { once: true });
      p.then(
        () => {
          signal.removeEventListener('abort', onAbort);
          resolve();
        },
        (e) => {
          signal.removeEventListener('abort', onAbort);
          reject(e);
        },
      );
    });
  }
}

/** Build a composed service whose every model profile is served by the given
 *  provider (a test double of the real interface). */
export function serviceWithProvider(
  provider: ModelProvider,
  opts: {
    profiles?: readonly ModelProfileDescriptor[];
    config?: ComposeOptionsConfig;
    solverFactory?: SolverFactory;
    interfaceBackends?: AllowedInterfaceBackends;
    log?: import('@xlayer/global-state').EventLog;
  } = {},
): ComposedService {
  const profiles = opts.profiles ?? DEFAULT_PROFILES;
  return composeCoordinatorService({
    profiles,
    providers: profiles.map((p) => ({ profileId: p.profileId, provider })),
    config: opts.config,
    solverFactory: opts.solverFactory,
    interfaceBackends: opts.interfaceBackends,
    log: opts.log,
  });
}

type ComposeOptionsConfig = Partial<{
  globalMaxConcurrent: number;
  leaseTtl: number;
  defaultMissionMaxConcurrent: number;
}>;

export interface DraftOptions {
  taskId?: string;
  intent?: string;
  role?: string;
  interfaces?: Array<{ id: string; capability: string }>;
  resourceClaims?: ResourceClaim[];
  modelRequirement?: TaskDraft['modelRequirement'];
  dependsOn?: string[];
  barrier?: { barrierId: string };
  evidenceRequired?: boolean;
  legacyResourceKeys?: string[];
  legacyPersisted?: boolean;
}

export function makeDraft(missionId: string, o: DraftOptions = {}): TaskDraft {
  return {
    taskId: o.taskId,
    missionId,
    intent: o.intent ?? 'do-work',
    specialization: {
      role: o.role ?? 'worker',
      capabilities: ['text-generation'],
      interfaces: o.interfaces ?? [],
    },
    resourceClaims: o.resourceClaims ?? [],
    modelRequirement: o.modelRequirement,
    dependsOn: o.dependsOn,
    barrier: o.barrier ? { barrierId: o.barrier.barrierId } : undefined,
    evidenceRequirements: o.evidenceRequired
      ? [{ kind: 'proof', description: 'required proof', required: true }]
      : [],
    debriefRequirements: [],
    legacyResourceKeys: o.legacyResourceKeys,
    legacyPersisted: o.legacyPersisted,
  };
}

export function policy(overrides: Partial<MissionPolicy> = {}): MissionPolicy {
  return defaultMissionPolicy(overrides);
}

/** Count tasks currently occupying a concurrency slot in a mission. */
export function activeCount(service: ComposedService, missionId: string): number {
  const m = service.coordinator.missionState(missionId);
  if (!m) return 0;
  let n = 0;
  for (const t of m.tasks.values()) {
    if (
      t.currentLease?.status === 'ACTIVE' &&
      (t.status === 'DISPATCH_GRANTED' || t.status === 'RUNNING' || t.status === 'PROPOSED')
    ) {
      n++;
    }
  }
  return n;
}

export function statusOf(
  service: ComposedService,
  missionId: string,
  taskId: string,
): string | undefined {
  return service.coordinator.taskState(missionId, taskId)?.status;
}

export function clockOf(service: ComposedService): Clock & { advance(n: number): number } {
  return service.clock;
}

/** Count committed events of a type (optionally for one task). */
export function countEvents(service: ComposedService, type: string, taskId?: string): number {
  return service.log.read().filter((e) => {
    if (e.type !== type) return false;
    if (taskId === undefined) return true;
    const p = e.payload as { taskId?: string };
    return p.taskId === taskId;
  }).length;
}

export function hasEvent(service: ComposedService, type: string): boolean {
  return service.log.read().some((e) => e.type === type);
}

export function eventSeq(service: ComposedService, type: string): number | undefined {
  return service.log.read().find((e) => e.type === type)?.seq;
}
