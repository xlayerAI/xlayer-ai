import { describe, it, expect } from 'vitest';
import {
  DefaultModelInvocationPort,
  EnvConfiguredRemoteProvider,
  LocalDeterministicProvider,
  ModelProviderRegistry,
  type ModelProvider,
} from '@xlayer/execution-ports';

const SECRETS = /\b(secret|credential|password|api[_-]?key|bearer|sk-[a-z0-9]+)\b/i;

const conformant: ModelProvider[] = [
  new LocalDeterministicProvider('local', 'local-model', ['text-generation', 'reasoning']),
  new LocalDeterministicProvider('local-code', 'local-code-model', ['code']),
];

describe('model conformance (production ModelProvider/ModelInvocationPort interfaces)', () => {
  for (const provider of conformant) {
    it(`${provider.providerId} conforms to the ModelProvider contract`, async () => {
      expect(typeof provider.available()).toBe('boolean');
      const out = await provider.generate({ profileId: 'p', prompt: 'hello world' });
      expect(typeof out.text).toBe('string');
      expect(out.usage.inputTokens).toBeGreaterThan(0);
      expect(out.usage.outputTokens).toBeGreaterThan(0);
      // No secret material is ever surfaced in a provider output.
      expect(out.text).not.toMatch(SECRETS);
      expect(JSON.stringify(out.usage)).not.toMatch(SECRETS);
    });
  }

  it('the invocation port records provider/model/profile for audit, with no secret material', async () => {
    const reg = new ModelProviderRegistry();
    reg.bind('prof', new LocalDeterministicProvider('local', 'local-model', ['text-generation']));
    const port = new DefaultModelInvocationPort(reg);
    const r = await port.invoke({ profileId: 'prof', prompt: 'hello' });
    expect(r.record).toEqual({
      provider: 'local',
      model: 'local-model',
      profileId: 'prof',
      usage: r.record.usage,
    });
    expect(JSON.stringify(r.record)).not.toMatch(SECRETS);
  });

  it('the invocation port blocks honestly when a provider is unavailable', async () => {
    const reg = new ModelProviderRegistry();
    reg.bind(
      'prof',
      new LocalDeterministicProvider('x', 'm', ['text-generation'], { available: false }),
    );
    const port = new DefaultModelInvocationPort(reg);
    await expect(port.invoke({ profileId: 'prof', prompt: 'hi' })).rejects.toThrow(/unavailable/i);
  });

  it('the invocation port blocks honestly when no adapter is bound', async () => {
    const port = new DefaultModelInvocationPort(new ModelProviderRegistry());
    await expect(port.invoke({ profileId: 'nope', prompt: 'hi' })).rejects.toThrow(/unavailable/i);
  });

  it('an env-configured remote provider is unavailable (blocks honestly) without a credential', async () => {
    const p = new EnvConfiguredRemoteProvider('remote', 'remote-model', ['text-generation'], {
      credentialEnvVar: 'XLAYER_MODEL_CREDENTIAL_ABSENT_FOR_TEST',
    });
    expect(p.available()).toBe(false);
    await expect(p.generate({ profileId: 'x', prompt: 'hi' })).rejects.toThrow();
  });
});
