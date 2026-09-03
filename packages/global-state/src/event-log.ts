import {
  AuthorityError,
  IdempotencyConflictError,
  requiredActorFor,
  eventCategory,
  EVENT_CATALOG,
  type ActorKind,
  type AnyEvent,
  type AppendRequest,
  type EventEnvelope,
  type EventType,
} from '@xlayer/contracts';
import { deepEqual } from './stable';

/** Event types an actor is authorized to append (compile-time derivation). */
export type EventTypeForActor<A extends ActorKind> = {
  [T in EventType]: (typeof EVENT_CATALOG)[T]['actor'] extends A ? T : never;
}[EventType];

export type IngressEventType = EventTypeForActor<'solver-ingress'>;
export type ControlPlaneEventType = EventTypeForActor<'coordinator'>;
export type SystemEventType = EventTypeForActor<'system'>;

/** A capability handle bound to a single actor. Holding it lets you append ONLY
 *  the event types that actor is authorized for — enforced at compile time by the
 *  `Allowed` bound AND at runtime by the log's authority check. This is the seam
 *  that makes it impossible for a Solver to forge control-plane/validator events. */
export interface ScopedAppender<Allowed extends EventType> {
  readonly actor: ActorKind;
  append<T extends Allowed>(req: AppendRequest<T>): EventEnvelope<T>;
}

export type Unsubscribe = () => void;

/** Append-only Event Log — the single source of durable truth. In-memory here, but
 *  the interface is storage-agnostic: projections are always rebuilt from it, never
 *  from process memory treated as authority.
 *
 *  RELOAD CONTRACT: `append()` is the ONLY mutation path — it is what assigns `seq`,
 *  enforces actor authority, and maintains the idempotency index (`byIdem`). There
 *  is no back-door that populates `events` without `append`. A persistence adapter
 *  therefore reloads a durable stream by REPLAYING it through `append()` (in seq
 *  order), which rebuilds `byIdem` exactly and preserves both the exact-replay
 *  no-op and the conflicting-replay fail-closed guarantees across a restart. Reading
 *  events into the array by any other route would leave the index empty and MUST NOT
 *  be done. `Projector.rebuild()` only READS (folds) the stream; it never mutates it. */
export class EventLog {
  private readonly events: AnyEvent[] = [];
  private readonly byIdem = new Map<string, number>();
  private readonly listeners = new Set<(e: AnyEvent) => void>();
  private closed = false;

  get lastSeq(): number {
    return this.events.length;
  }

  /** Low-level authorized append. `actor` MUST match the event type's authorized
   *  actor or an AuthorityError is thrown (forgery prevention). */
  append<T extends EventType>(actor: ActorKind, req: AppendRequest<T>): EventEnvelope<T> {
    if (this.closed) throw new Error('event log is closed (post-shutdown append rejected)');
    const required = requiredActorFor(req.type);
    if (actor !== required) {
      throw new AuthorityError(
        `actor '${actor}' may not append '${req.type}' (requires '${required}')`,
      );
    }
    if (req.idempotencyKey != null) {
      const existingIdx = this.byIdem.get(req.idempotencyKey);
      if (existingIdx !== undefined) {
        const existing = this.events[existingIdx]!;
        const sameShape =
          existing.type === req.type &&
          existing.missionId === req.missionId &&
          deepEqual(existing.payload, req.payload);
        if (sameShape) return existing as EventEnvelope<T>; // exact replay => no-op
        throw new IdempotencyConflictError(req.idempotencyKey); // conflicting => fail closed
      }
    }
    const env: EventEnvelope<T> = {
      seq: this.events.length + 1,
      missionId: req.missionId,
      type: req.type,
      actor,
      category: eventCategory(req.type),
      at: req.at,
      idempotencyKey: req.idempotencyKey,
      payload: req.payload,
    };
    this.events.push(env as AnyEvent);
    if (req.idempotencyKey != null) this.byIdem.set(req.idempotencyKey, this.events.length - 1);
    for (const l of this.listeners) l(env as AnyEvent);
    return env;
  }

  /** Hand out an actor-scoped appender. The returned handle can append only the
   *  actor's authorized event types. */
  appenderFor<A extends ActorKind>(actor: A): ScopedAppender<EventTypeForActor<A>> {
    return {
      actor,
      append: <T extends EventTypeForActor<A>>(req: AppendRequest<T>) => this.append(actor, req),
    };
  }

  read(fromSeqExclusive = 0): readonly AnyEvent[] {
    return fromSeqExclusive <= 0 ? this.events.slice() : this.events.slice(fromSeqExclusive);
  }

  /** Whether an idempotency key has already been admitted (durable exactly-once
   *  admission check). */
  hasIdempotencyKey(key: string): boolean {
    return this.byIdem.has(key);
  }

  subscribe(listener: (e: AnyEvent) => void): Unsubscribe {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  /** Close the log: no further appends accepted (shutdown fence). */
  close(): void {
    this.closed = true;
    this.listeners.clear();
  }

  isClosed(): boolean {
    return this.closed;
  }
}
