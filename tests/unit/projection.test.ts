import { describe, it, expect } from 'vitest';
import { emptyProjection, stableStringify } from '@xlayer/global-state';
import { applyEvent } from '@xlayer/state-projector';
import { ControlledProvider, serviceWithProvider, makeDraft, policy } from '../helpers/harness';

describe('projection determinism (rebuild from log is authoritative)', () => {
  it('folding the same log twice yields identical projections', async () => {
    const provider = new ControlledProvider();
    provider.releaseAll();
    const svc = serviceWithProvider(provider);
    const c = svc.coordinator;
    c.openMission('m1', policy());
    c.submitDraft(makeDraft('m1', { taskId: 'a' }));
    c.submitDraft(
      makeDraft('m1', { taskId: 'b', resourceClaims: [{ key: 'db:x', mode: 'EXCLUSIVE_WRITE' }] }),
    );
    await c.settle();

    const events = svc.log.read();
    const fold = () => {
      const s = emptyProjection();
      for (const e of events) applyEvent(s, e);
      return s;
    };
    const s1 = fold();
    const s2 = fold();

    // Deterministic fold: two independent rebuilds are byte-identical.
    const serialize = (s: ReturnType<typeof fold>) =>
      stableStringify({
        missions: [...s.missions].map(([id, m]) => [
          id,
          m.status,
          [...m.tasks].map(([tid, tp]) => [tid, tp.status]),
        ]),
        ledgerSize: s.resourceLedger.size,
        lastSeq: s.lastSeq,
      });
    expect(serialize(s1)).toBe(serialize(s2));
    expect(s1.lastSeq).toBe(events.length);
  });
});
