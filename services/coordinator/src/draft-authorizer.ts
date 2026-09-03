import {
  TaskBlockedError,
  ValidationError,
  barrierId as toBarrierId,
  taskId as toTaskId,
  type BlockReason,
  type InterfaceHandleRef,
  type MissionPolicy,
  type Task,
  type TaskDraft,
  type TaskId,
  type TaskSpecialization,
} from '@xlayer/contracts';
import type { MissionId } from '@xlayer/contracts';
import type { ModelProfileRegistry } from '@xlayer/execution-ports';
import { resolveModelProfile } from './model-allocator';
import { validateResourceClaims } from './resource-validator';

export type AuthorizeResult =
  | { readonly kind: 'authorized'; readonly task: Task }
  | {
      readonly kind: 'blocked';
      readonly taskId: TaskId;
      readonly reason: BlockReason;
      readonly detail: string;
    };

function validateSpecialization(
  spec: TaskSpecialization,
  policy: MissionPolicy,
): TaskSpecialization {
  if (!spec || typeof spec.role !== 'string' || spec.role.length === 0) {
    throw new ValidationError('specialization.role is required', 'BAD_SPECIALIZATION');
  }
  const allowed = new Set(policy.allowedInterfaces);
  const interfaces: InterfaceHandleRef[] = [];
  for (const h of spec.interfaces) {
    if (!allowed.has(h.id)) {
      throw new ValidationError(
        `interface handle ${h.id} is not permitted by mission policy`,
        'INTERFACE_AUTHORITY',
      );
    }
    interfaces.push({ id: h.id, capability: h.capability });
  }
  return { role: spec.role, capabilities: [...spec.capabilities], interfaces };
}

/**
 * Deterministic Task authorization. Workers/Solvers PROPOSE (a TaskDraft); only the
 * Coordinator authorizes durable mission decisions. This function enforces scope,
 * schema, authority, model allocation and typed resource claims, then stamps the
 * canonical Task. It NEVER executes strategic work — it only validates.
 */
export class DraftAuthorizer {
  constructor(private readonly registry: ModelProfileRegistry) {}

  authorize(
    draft: TaskDraft,
    missionId: MissionId,
    policy: MissionPolicy,
    allocateTaskId: (proposed?: string) => TaskId,
  ): AuthorizeResult {
    if (draft.missionId !== missionId) {
      throw new ValidationError(
        `draft mission ${draft.missionId} does not match target mission ${missionId}`,
        'MISSION_MISMATCH',
      );
    }
    if (typeof draft.intent !== 'string' || draft.intent.length === 0) {
      throw new ValidationError('draft.intent is required', 'BAD_INTENT');
    }

    const id = allocateTaskId(draft.taskId);
    const specialization = validateSpecialization(draft.specialization, policy);
    const resourceClaims = validateResourceClaims(draft, policy);
    const dependsOn: TaskId[] = (draft.dependsOn ?? []).map((d) => toTaskId(d));
    const barrier = draft.barrier ? { barrierId: toBarrierId(draft.barrier.barrierId) } : undefined;

    // Model allocation may block honestly (missing/incompatible) -> BLOCKED, no task.
    let modelAllocation;
    try {
      modelAllocation = resolveModelProfile(draft.modelRequirement, policy, this.registry);
    } catch (err) {
      if (err instanceof TaskBlockedError) {
        return { kind: 'blocked', taskId: id, reason: err.reason, detail: err.message };
      }
      throw err;
    }

    const task: Task = {
      taskId: id,
      missionId,
      intent: draft.intent,
      status: 'AUTHORIZED',
      specialization,
      resourceClaims,
      dependsOn,
      barrier,
      authority: {
        missionId,
        sandboxVersion: policy.sandboxVersion,
        targetVersion: policy.targetVersion,
        authorityEpoch: policy.authorityEpoch,
      },
      modelAllocation,
      evidenceRequirements: [...draft.evidenceRequirements],
      debriefRequirements: [...draft.debriefRequirements],
    };
    return { kind: 'authorized', task };
  }
}
