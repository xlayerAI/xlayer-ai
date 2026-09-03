import type { AnyEvent, MissionId, TaskId } from '@xlayer/contracts';
import {
  emptyProjection,
  isActive,
  type EventLog,
  type MissionProjection,
  type ProjectionState,
  type TaskProjection,
  type Unsubscribe,
} from '@xlayer/global-state';
import { applyEvent } from './reducer';

/** Maintains the canonical projection by folding the Event Log. On construction it
 *  rebuilds from the full log (restart recovery), then applies live appends. The
 *  projection is a pure function of the log — never treated as independent truth. */
export class Projector {
  private state: ProjectionState = emptyProjection();
  private unsub: Unsubscribe | undefined;

  constructor(private readonly log: EventLog) {
    this.rebuild();
  }

  /** Rebuild authoritative projection from the entire durable log (restart path). */
  rebuild(): void {
    this.state = emptyProjection();
    for (const e of this.log.read()) applyEvent(this.state, e);
  }

  /** Subscribe to live appends so the projection tracks the log incrementally. */
  attach(): Unsubscribe {
    if (this.unsub) return this.unsub;
    this.unsub = this.log.subscribe((e: AnyEvent) => applyEvent(this.state, e));
    return this.unsub;
  }

  detach(): void {
    this.unsub?.();
    this.unsub = undefined;
  }

  get(): ProjectionState {
    return this.state;
  }

  mission(id: MissionId): MissionProjection | undefined {
    return this.state.missions.get(id);
  }

  task(missionId: MissionId, taskId: TaskId): TaskProjection | undefined {
    return this.state.missions.get(missionId)?.tasks.get(taskId);
  }

  tasks(missionId: MissionId): TaskProjection[] {
    const m = this.state.missions.get(missionId);
    return m ? [...m.tasks.values()] : [];
  }

  /** Count of tasks in a mission that currently occupy a concurrency slot. */
  activeCount(missionId: MissionId): number {
    return this.tasks(missionId).filter(isActive).length;
  }

  /** Global count of concurrency-occupying tasks across all missions. */
  globalActiveCount(): number {
    let n = 0;
    for (const m of this.state.missions.values()) {
      for (const t of m.tasks.values()) if (isActive(t)) n++;
    }
    return n;
  }
}
