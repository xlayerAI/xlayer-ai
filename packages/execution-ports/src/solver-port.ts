import type { SolverTaskPackage } from './task-package';

/** An ephemeral, short-lived Solver. `run` executes the task, posting observations,
 *  progress, a completion proposal and a debrief through the ingress seam. It
 *  resolves when the attempt reaches a terminal ingress outcome (proposal+debrief,
 *  honest failure) or is aborted. It never resolves into durable mission truth —
 *  the Coordinator reconciles the ingress events separately. */
export interface Solver {
  readonly leaseId: string;
  run(): Promise<void>;
}

/** Produces a fresh Solver bound to a single task package. The concrete factory
 *  lives in the solver runtime and is injected into the Coordinator, so the
 *  Coordinator depends only on this port. */
export interface SolverFactory {
  create(pkg: SolverTaskPackage): Solver;
}
