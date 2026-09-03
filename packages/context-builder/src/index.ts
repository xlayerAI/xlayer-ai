import type { ContextPackage, ContextRef, Task } from '@xlayer/contracts';

export interface ContextSource {
  /** Return reference-only pointers relevant to a task. Implementations must never
   *  return raw secret material — only resolvable references and optional digests. */
  referencesFor(task: Task): readonly ContextRef[];
}

/** Builds the reference-only context package handed to a Solver. It grants no
 *  authority and inlines no blobs or secrets — only references. */
export class ContextBuilder {
  constructor(private readonly sources: readonly ContextSource[] = []) {}

  build(task: Task): ContextPackage {
    const references: ContextRef[] = [];
    // Always include the task's declared evidence requirements as references so the
    // Solver knows what to produce, without granting any additional authority.
    for (const req of task.evidenceRequirements) {
      references.push({
        id: `evidence:${req.kind}`,
        kind: 'evidence-requirement',
        ref: req.kind,
        note: req.description,
      });
    }
    for (const src of this.sources) {
      for (const r of src.referencesFor(task)) references.push(r);
    }
    return {
      taskId: task.taskId,
      references,
      summary: `context for ${task.taskId} (${references.length} reference(s), reference-only)`,
    };
  }
}
