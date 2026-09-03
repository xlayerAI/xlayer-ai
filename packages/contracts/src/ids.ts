/** Nominal (branded) identifier types. Construct via the validating factories. */
export type Brand<T, B extends string> = T & { readonly __brand: B };

export type MissionId = Brand<string, 'MissionId'>;
export type TaskId = Brand<string, 'TaskId'>;
export type LeaseId = Brand<string, 'LeaseId'>;
export type BarrierId = Brand<string, 'BarrierId'>;

const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

function make<T extends string>(kind: string, raw: string): T {
  if (typeof raw !== 'string' || !ID_RE.test(raw)) {
    throw new Error(`invalid ${kind} id: ${JSON.stringify(raw)}`);
  }
  return raw as T;
}

export const missionId = (raw: string): MissionId => make<MissionId>('mission', raw);
export const taskId = (raw: string): TaskId => make<TaskId>('task', raw);
export const leaseId = (raw: string): LeaseId => make<LeaseId>('lease', raw);
export const barrierId = (raw: string): BarrierId => make<BarrierId>('barrier', raw);

export function isValidIdString(raw: string): boolean {
  return typeof raw === 'string' && ID_RE.test(raw);
}
