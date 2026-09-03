import type { ModelProfileDescriptor, MissionPolicy } from '@xlayer/contracts';
import { EventLog, LogicalClock, type Clock } from '@xlayer/global-state';
import {
  DefaultModelInvocationPort,
  EnvConfiguredRemoteProvider,
  ModelProfileRegistry,
  ModelProviderRegistry,
  type AllowedInterfaceBackends,
  type ModelInvocationPort,
  type ModelProvider,
  type SolverFactory,
} from '@xlayer/execution-ports';
import { Coordinator, type CoordinatorConfig } from '@xlayer/coordinator';
import { DefaultSolverFactory } from '@xlayer/solver';

/** Provider-neutral default profiles. These are capability descriptors only — the
 *  mapping to any concrete provider lives entirely in the adapter layer. */
export const DEFAULT_PROFILES: readonly ModelProfileDescriptor[] = [
  {
    profileId: 'general',
    capabilities: ['text-generation', 'tool-use', 'reasoning'],
    contextLimit: 128_000,
    outputLimit: 8_000,
    policyTags: ['standard'],
  },
  {
    profileId: 'fast',
    capabilities: ['text-generation'],
    contextLimit: 32_000,
    outputLimit: 4_000,
    policyTags: ['standard'],
  },
  {
    profileId: 'deep',
    capabilities: ['reasoning', 'long-context', 'code'],
    contextLimit: 200_000,
    outputLimit: 16_000,
    policyTags: ['standard', 'elevated'],
  },
];

export interface ComposeOptions {
  readonly clock?: Clock;
  readonly log?: EventLog;
  readonly config?: Partial<CoordinatorConfig>;
  readonly profiles?: readonly ModelProfileDescriptor[];
  /** Provider bindings. If omitted, every profile binds to an env-configured remote
   *  provider that blocks HONESTLY when unconfigured (the production default — the
   *  mission fails closed rather than fabricating output). Tests inject concrete
   *  providers here to drive deterministic verification of the same interfaces. */
  readonly providers?: ReadonlyArray<{
    readonly profileId: string;
    readonly provider: ModelProvider;
  }>;
  readonly solverFactory?: SolverFactory;
  readonly interfaceBackends?: AllowedInterfaceBackends;
}

export interface ComposedService {
  readonly coordinator: Coordinator;
  readonly log: EventLog;
  readonly clock: LogicalClock;
  readonly profileRegistry: ModelProfileRegistry;
  readonly providerRegistry: ModelProviderRegistry;
  readonly modelPort: ModelInvocationPort;
}

/** The real production composition. Wires contracts, ports, the model registries,
 *  the Solver runtime and the Coordinator into a running service. Contains no
 *  provider-specific branching whatsoever. */
export function composeCoordinatorService(options: ComposeOptions = {}): ComposedService {
  const clock = (options.clock as LogicalClock) ?? new LogicalClock();
  const log = options.log ?? new EventLog();

  const profileRegistry = new ModelProfileRegistry();
  const profiles = options.profiles ?? DEFAULT_PROFILES;
  for (const p of profiles) profileRegistry.register(p);

  const providerRegistry = new ModelProviderRegistry();
  if (options.providers) {
    for (const { profileId, provider } of options.providers)
      providerRegistry.bind(profileId, provider);
  } else {
    // Production default: honest-blocking remote binding per profile.
    for (const p of profiles) {
      providerRegistry.bind(
        p.profileId,
        new EnvConfiguredRemoteProvider(
          `remote-${p.profileId}`,
          `model-${p.profileId}`,
          p.capabilities,
          {
            credentialEnvVar: 'XLAYER_MODEL_CREDENTIAL',
          },
        ),
      );
    }
  }
  const modelPort = new DefaultModelInvocationPort(providerRegistry);

  const coordinator = new Coordinator({
    clock,
    log,
    config: options.config,
    profileRegistry,
    modelPort,
    solverFactory: options.solverFactory ?? new DefaultSolverFactory(),
    interfaceBackends: options.interfaceBackends ?? {},
  });

  return { coordinator, log, clock, profileRegistry, providerRegistry, modelPort };
}

/** Convenience builder for a mission policy with sensible provider-neutral defaults. */
export function defaultMissionPolicy(overrides: Partial<MissionPolicy> = {}): MissionPolicy {
  return {
    allowedModelProfiles: ['general', 'fast', 'deep'],
    allowedModelCapabilities: [
      'text-generation',
      'tool-use',
      'reasoning',
      'long-context',
      'code',
      'vision',
    ],
    allowedPolicyTags: ['standard', 'elevated'],
    defaultModelProfileId: 'general',
    maxConcurrentTasks: 4,
    allowedInterfaces: ['browser', 'attack-machine', 'model'],
    sandboxVersion: 1,
    targetVersion: 1,
    authorityEpoch: 1,
    ...overrides,
  };
}
