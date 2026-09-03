// Compile-only contract type-tests. Run via `pnpm contract:type-tests`.
import type {
  ActorKind,
  ResourceMode,
  ModelCapability,
  EventType,
  EventPayloadMap,
  EventEnvelope,
  TaskDraft,
  ResolvedModelProfile,
  AppendRequest,
} from '../src/index';
import { EVENT_CATALOG } from '../src/index';

type Equal<A, B> =
  (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false;
type Expect<T extends true> = T;

// Enum unions are exactly the generated members.
type _mode = Expect<Equal<ResourceMode, 'SHARED_READ' | 'EXCLUSIVE_WRITE' | 'COORDINATED_BARRIER'>>;
type _actor = Expect<Equal<ActorKind, 'coordinator' | 'solver-ingress' | 'system'>>;

// Every catalog key is an EventType and vice-versa.
type _evt = Expect<Equal<EventType, keyof typeof EVENT_CATALOG>>;

// Every EventType has a payload entry (coverage), enforced structurally.
type _cover = Expect<EventType extends keyof EventPayloadMap ? true : false>;

// Ingress events are authored only by the solver-ingress actor in the catalog.
type _ingressActor = Expect<
  Equal<(typeof EVENT_CATALOG)['SolverProposal']['actor'], 'solver-ingress'>
>;
type _controlActor = Expect<Equal<(typeof EVENT_CATALOG)['LeaseGranted']['actor'], 'coordinator'>>;

// A SolverProposal envelope's payload carries a fencing token and idempotency key.
type Proposal = EventEnvelope<'SolverProposal'>;
type _hasFence = Expect<Equal<Proposal['payload']['fencingToken'], number>>;
type _hasIdem = Expect<Equal<Proposal['payload']['idempotencyKey'], string>>;

// ResolvedModelProfile source is the compat-aware union.
type _src = Expect<Equal<ResolvedModelProfile['source'], 'explicit' | 'mission-default-compat'>>;

// Model requirement is optional and provider-neutral (a capability list, not a provider).
const draft: TaskDraft = {
  missionId: 'm1',
  intent: 'demo',
  specialization: { role: 'r', capabilities: [], interfaces: [] },
  resourceClaims: [{ key: 'db:a', mode: 'SHARED_READ' }],
  modelRequirement: { requiredCapabilities: ['reasoning' satisfies ModelCapability] },
  evidenceRequirements: [],
  debriefRequirements: [],
};
void draft;

// AppendRequest payloads are keyed by event type.
const req: AppendRequest<'SolverProgress'> = {
  missionId: 'm1' as EventEnvelope['missionId'],
  type: 'SolverProgress',
  at: 0,
  payload: {
    taskId: 't1' as Proposal['payload']['taskId'],
    leaseId: 'l1' as Proposal['payload']['leaseId'],
    fencingToken: 1,
    progress: 0.5,
  },
};
void req;

export {};
