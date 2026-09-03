import { describe, it, expect } from 'vitest';
import { EventLog } from '@xlayer/global-state';
import {
  AuthorityError,
  IdempotencyConflictError,
  missionId,
  taskId,
  leaseId,
} from '@xlayer/contracts';

const m = missionId('m1');
const t = taskId('t1');
const l = leaseId('t1:a1');

describe('EventLog authority + idempotency', () => {
  it('assigns strictly increasing seq', () => {
    const log = new EventLog();
    const a = log.append('coordinator', {
      missionId: m,
      type: 'TaskReady',
      at: 0,
      payload: { taskId: t },
    });
    const b = log.append('coordinator', {
      missionId: m,
      type: 'TaskReady',
      at: 0,
      payload: { taskId: taskId('t2') },
    });
    expect(a.seq).toBe(1);
    expect(b.seq).toBe(2);
  });

  it('rejects an actor appending an event it is not authorized for', () => {
    const log = new EventLog();
    expect(() =>
      log.append('solver-ingress', {
        missionId: m,
        type: 'TaskCompleted',
        at: 0,
        payload: { taskId: t, leaseId: l },
      }),
    ).toThrow(AuthorityError);
    expect(() =>
      log.append('coordinator', {
        missionId: m,
        type: 'SolverProposal',
        at: 0,
        payload: {
          taskId: t,
          leaseId: l,
          fencingToken: 1,
          attempt: 1,
          idempotencyKey: 'k',
          proposal: { kind: 'x', summary: '', evidence: [] },
        },
      }),
    ).toThrow(AuthorityError);
  });

  it('treats an exact idempotent replay as a no-op and returns the original event', () => {
    const log = new EventLog();
    const first = log.append('coordinator', {
      missionId: m,
      type: 'DispatchGranted',
      at: 0,
      idempotencyKey: 'k1',
      payload: {
        taskId: t,
        leaseId: l,
        fencingToken: 1,
        attempt: 1,
        idempotencyKey: 'k1',
        modelProfileId: 'general',
      },
    });
    const replay = log.append('coordinator', {
      missionId: m,
      type: 'DispatchGranted',
      at: 0,
      idempotencyKey: 'k1',
      payload: {
        taskId: t,
        leaseId: l,
        fencingToken: 1,
        attempt: 1,
        idempotencyKey: 'k1',
        modelProfileId: 'general',
      },
    });
    expect(replay.seq).toBe(first.seq);
    expect(log.lastSeq).toBe(1); // no new event appended
  });

  it('fails closed on a conflicting idempotent replay', () => {
    const log = new EventLog();
    log.append('coordinator', {
      missionId: m,
      type: 'DispatchGranted',
      at: 0,
      idempotencyKey: 'k1',
      payload: {
        taskId: t,
        leaseId: l,
        fencingToken: 1,
        attempt: 1,
        idempotencyKey: 'k1',
        modelProfileId: 'general',
      },
    });
    expect(() =>
      log.append('coordinator', {
        missionId: m,
        type: 'DispatchGranted',
        at: 0,
        idempotencyKey: 'k1',
        payload: {
          taskId: t,
          leaseId: l,
          fencingToken: 2,
          attempt: 2,
          idempotencyKey: 'k1',
          modelProfileId: 'deep',
        },
      }),
    ).toThrow(IdempotencyConflictError);
  });

  it('rejects appends after close (shutdown fence)', () => {
    const log = new EventLog();
    log.close();
    expect(() =>
      log.append('coordinator', { missionId: m, type: 'TaskReady', at: 0, payload: { taskId: t } }),
    ).toThrow();
  });
});
