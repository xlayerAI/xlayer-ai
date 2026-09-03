import { BackendUnavailableError, type ModelCapability } from '@xlayer/contracts';
import type { ModelInvocationRequest, ModelProvider } from './model';

function tokenCount(s: string): number {
  // Deterministic, provider-neutral token estimate (no external tokenizer).
  return Math.max(1, Math.ceil(s.length / 4));
}

/** A real remote provider binding configured from the environment. When its
 *  credential/config is absent it reports unavailable and blocks HONESTLY — the
 *  production default, so a mission without a configured provider fails closed
 *  rather than fabricating output. This is intentionally provider-agnostic: a
 *  concrete client is injected, never hard-coded to a named vendor. */
export class EnvConfiguredRemoteProvider implements ModelProvider {
  constructor(
    readonly providerId: string,
    readonly model: string,
    readonly capabilities: readonly ModelCapability[],
    private readonly opts: {
      readonly credentialEnvVar: string;
      readonly client?: (
        req: ModelInvocationRequest,
        credential: string,
      ) => Promise<{
        text: string;
        usage: { inputTokens: number; outputTokens: number };
      }>;
    },
  ) {}

  private credential(): string | undefined {
    const v = process.env[this.opts.credentialEnvVar];
    return v && v.length > 0 ? v : undefined;
  }

  available(): boolean {
    return this.credential() !== undefined && this.opts.client !== undefined;
  }

  async generate(req: ModelInvocationRequest): Promise<{
    text: string;
    usage: { inputTokens: number; outputTokens: number };
  }> {
    const credential = this.credential();
    if (!credential || !this.opts.client) {
      throw new BackendUnavailableError(
        'model-provider',
        `remote provider ${this.providerId} not configured (${this.opts.credentialEnvVar} unset)`,
      );
    }
    // The credential never appears in the returned text/usage/record.
    return this.opts.client(req, credential);
  }
}

/** A self-contained local execution provider (no network, deterministic). Conforms
 *  to the same production ModelProvider interface; used for offline/dev runs and as
 *  a concrete adapter for conformance verification. Availability is configurable to
 *  exercise the honest-block path. */
export class LocalDeterministicProvider implements ModelProvider {
  private isAvailable: boolean;
  constructor(
    readonly providerId: string,
    readonly model: string,
    readonly capabilities: readonly ModelCapability[],
    opts: { available?: boolean } = {},
  ) {
    this.isAvailable = opts.available ?? true;
  }

  setAvailable(v: boolean): void {
    this.isAvailable = v;
  }

  available(): boolean {
    return this.isAvailable;
  }

  async generate(req: ModelInvocationRequest): Promise<{
    text: string;
    usage: { inputTokens: number; outputTokens: number };
  }> {
    if (!this.isAvailable) {
      throw new BackendUnavailableError('model-provider', `${this.providerId} unavailable`);
    }
    const text = `resolved(${this.providerId}):${req.prompt.length}`;
    return {
      text,
      usage: { inputTokens: tokenCount(req.prompt), outputTokens: tokenCount(text) },
    };
  }
}
