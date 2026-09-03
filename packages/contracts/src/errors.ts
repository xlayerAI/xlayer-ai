import type { BlockReason } from './generated/enums';

/** Base class for all deterministic-guard rejections. Never swallow these. */
export class CoordinatorError extends Error {
  override readonly name: string = 'CoordinatorError';
  constructor(message: string) {
    super(message);
  }
}

/** Raised when a proposed draft/claim/model requirement fails a deterministic check. */
export class ValidationError extends CoordinatorError {
  override readonly name = 'ValidationError';
  constructor(
    message: string,
    readonly code: string,
  ) {
    super(message);
  }
}

/** Raised when an actor attempts an event it is not authorized to append. */
export class AuthorityError extends CoordinatorError {
  override readonly name = 'AuthorityError';
}

/** Raised when an external backend (Browser Runtime, Attack Machine, provider) is
 *  unavailable. This is an HONEST block, never converted into fabricated success. */
export class BackendUnavailableError extends CoordinatorError {
  override readonly name = 'BackendUnavailableError';
  readonly blockReason: BlockReason = 'BACKEND_UNAVAILABLE';
  constructor(
    readonly backend: string,
    detail?: string,
  ) {
    super(`backend unavailable: ${backend}${detail ? ` (${detail})` : ''}`);
  }
}

/** Raised when a fenced operation is superseded (stale/expired/cancelled lease). */
export class FencingError extends CoordinatorError {
  override readonly name = 'FencingError';
}

/** Raised when an idempotent append conflicts with an existing key (fail-closed). */
export class IdempotencyConflictError extends CoordinatorError {
  override readonly name = 'IdempotencyConflictError';
  constructor(readonly idempotencyKey: string) {
    super(`idempotency conflict for key ${idempotencyKey}`);
  }
}

/** A task is blocked for an honest reason and must not dispatch a Solver. */
export class TaskBlockedError extends CoordinatorError {
  override readonly name = 'TaskBlockedError';
  constructor(
    readonly reason: BlockReason,
    detail: string,
  ) {
    super(`task blocked (${reason}): ${detail}`);
  }
}
