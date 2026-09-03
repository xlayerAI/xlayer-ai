import type { TaskId } from './ids';

/** A reference-only pointer to context material. Never inlines raw blobs or
 *  secrets — only a resolvable reference and an optional integrity digest. */
export interface ContextRef {
  readonly id: string;
  readonly kind: string;
  readonly ref: string;
  readonly digest?: string;
  readonly note?: string;
}

/** The reference-only context package handed to a Solver. It grants no authority
 *  and carries no durable-write capability. */
export interface ContextPackage {
  readonly taskId: TaskId;
  readonly references: readonly ContextRef[];
  readonly summary?: string;
}
