import {
  BackendUnavailableError,
  ValidationError,
  type ModelCapability,
  type ModelInvocationRecord,
  type ModelProfileDescriptor,
} from '@xlayer/contracts';

// ---------------------------------------------------------------------------
// Provider-neutral model profile registry (consumed by Coordinator domain).
// ---------------------------------------------------------------------------

/** Registry of provider-neutral profile descriptors. The Coordinator validates
 *  per-task model requirements against these descriptors and never sees a provider. */
export class ModelProfileRegistry {
  private readonly map = new Map<string, ModelProfileDescriptor>();

  register(desc: ModelProfileDescriptor): this {
    if (this.map.has(desc.profileId)) {
      throw new ValidationError(`duplicate model profile ${desc.profileId}`, 'DUPLICATE_PROFILE');
    }
    this.map.set(desc.profileId, desc);
    return this;
  }

  has(profileId: string): boolean {
    return this.map.has(profileId);
  }

  get(profileId: string): ModelProfileDescriptor | undefined {
    return this.map.get(profileId);
  }

  list(): ModelProfileDescriptor[] {
    return [...this.map.values()];
  }
}

// ---------------------------------------------------------------------------
// Provider adapter layer. THE ONLY place a concrete provider binding lives. The
// Coordinator never imports or branches on any of this.
// ---------------------------------------------------------------------------

export interface ModelInvocationRequest {
  readonly profileId: string;
  readonly prompt: string;
  readonly maxOutputTokens?: number;
  readonly signal?: AbortSignal;
}

export interface ModelInvocationResult {
  readonly text: string;
  readonly record: ModelInvocationRecord;
}

export interface ModelInvocationPort {
  invoke(req: ModelInvocationRequest): Promise<ModelInvocationResult>;
}

/** A concrete provider adapter. Reports its own availability (credentials/config)
 *  and must NEVER surface secret material in its outputs. */
export interface ModelProvider {
  readonly providerId: string;
  readonly model: string;
  readonly capabilities: readonly ModelCapability[];
  available(): boolean;
  generate(req: ModelInvocationRequest): Promise<{
    text: string;
    usage: { inputTokens: number; outputTokens: number };
  }>;
}

/** Maps a provider-neutral profileId to the concrete adapter that serves it. */
export class ModelProviderRegistry {
  private readonly byProfile = new Map<string, ModelProvider>();

  bind(profileId: string, provider: ModelProvider): this {
    this.byProfile.set(profileId, provider);
    return this;
  }

  forProfile(profileId: string): ModelProvider | undefined {
    return this.byProfile.get(profileId);
  }

  providers(): ModelProvider[] {
    return [...new Set(this.byProfile.values())];
  }
}

/** Default invocation port: resolves profile -> provider and blocks HONESTLY if no
 *  adapter is bound or the adapter is not configured (no credentials). It records
 *  provider/model/usage for audit but carries no secret material. */
export class DefaultModelInvocationPort implements ModelInvocationPort {
  constructor(private readonly providers: ModelProviderRegistry) {}

  async invoke(req: ModelInvocationRequest): Promise<ModelInvocationResult> {
    const provider = this.providers.forProfile(req.profileId);
    if (!provider) {
      throw new BackendUnavailableError(
        'model-provider',
        `no adapter bound for profile ${req.profileId}`,
      );
    }
    if (!provider.available()) {
      throw new BackendUnavailableError(
        'model-provider',
        `provider for profile ${req.profileId} is not configured`,
      );
    }
    const out = await provider.generate(req);
    const record: ModelInvocationRecord = {
      provider: provider.providerId,
      model: provider.model,
      profileId: req.profileId,
      usage: out.usage,
    };
    return { text: out.text, record };
  }
}
