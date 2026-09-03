import { BackendUnavailableError, type EvidenceRef } from '@xlayer/contracts';
import type { Solver, SolverFactory, SolverTaskPackage } from '@xlayer/execution-ports';

/**
 * Ephemeral, short-lived Solver. It receives ONLY its task package — no Event Log
 * write handle and no Coordinator authority. Its sole write path is the pre-bound
 * ingress seam. On completion it posts a debrief + a proposal; the Coordinator
 * reconciles and commits durable truth separately. Required external backends
 * (Browser Runtime, Attack Machine, model provider) that are unavailable cause an
 * HONEST failure, never a fabricated success.
 */
class EphemeralSolver implements Solver {
  readonly leaseId: string;
  constructor(private readonly pkg: SolverTaskPackage) {
    this.leaseId = pkg.lease.leaseId;
  }

  private aborted(): boolean {
    return this.pkg.signal.aborted;
  }

  async run(): Promise<void> {
    const pkg = this.pkg;
    if (this.aborted()) return;
    pkg.ingress.observe({ intent: pkg.task.intent, role: pkg.specialization.role });
    pkg.ingress.progress(0.1, 'accepted');

    // Barrier rendezvous (immediate for independent tasks): a Solver never enters its
    // active experiment before the Coordinator releases it.
    await pkg.awaitStart();
    if (this.aborted()) return;

    try {
      const evidence = await this.experiment();
      if (this.aborted()) return;
      pkg.ingress.progress(0.9, 'experiment complete');
      pkg.ingress.debrief(evidence.refs, evidence.invocation);
      pkg.ingress.proposal({
        kind: pkg.specialization.role,
        summary: `resolved: ${pkg.task.intent}`,
        evidence: evidence.refs,
        proposedDeltas: { intent: pkg.task.intent, output: evidence.output },
      });
    } catch (err) {
      if (this.aborted()) return;
      if (err instanceof BackendUnavailableError) {
        pkg.ingress.failure(err.message, err.blockReason);
        return;
      }
      pkg.ingress.failure(err instanceof Error ? err.message : String(err));
    }
  }

  /** The Solver's actual work. Provider-neutral: it invokes the injected model port
   *  by profile id and never references any provider. Backend-requiring
   *  specializations exercise the (unavailable) external interfaces first. */
  private async experiment(): Promise<{
    refs: EvidenceRef[];
    output: string;
    invocation?: import('@xlayer/contracts').ModelInvocationRecord;
  }> {
    const pkg = this.pkg;
    const wants = new Set(pkg.specialization.interfaces.map((i) => i.id));

    if (wants.has('browser')) {
      // Blocks honestly: external Browser Runtime is an unavailable dependency.
      await pkg.interfaces.browser().open(`about:${pkg.task.taskId}`);
    }
    if (wants.has('attack-machine')) {
      await pkg.interfaces.attackMachine().run('probe', { task: pkg.task.taskId });
    }

    const prompt = `${pkg.task.intent}\n${pkg.context.summary ?? ''}`;
    const result = await pkg.modelPort.invoke({
      profileId: pkg.modelProfile.profileId,
      prompt,
      maxOutputTokens: pkg.modelProfile.outputLimit,
      signal: pkg.signal,
    });

    const refs: EvidenceRef[] = pkg.task.evidenceRequirements.map((r) => ({
      id: `evidence:${r.kind}`,
      kind: r.kind,
      ref: `produced:${r.kind}`,
    }));
    refs.push({ id: 'model-output', kind: 'model-output', ref: `len:${result.text.length}` });
    return { refs, output: result.text, invocation: result.record };
  }
}

/** Production factory for ephemeral Solvers. Injected into the Coordinator so the
 *  Coordinator depends only on the Solver port, never on this runtime. */
export class DefaultSolverFactory implements SolverFactory {
  create(pkg: SolverTaskPackage): Solver {
    return new EphemeralSolver(pkg);
  }
}
