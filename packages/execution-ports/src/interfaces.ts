import { ValidationError } from '@xlayer/contracts';
import {
  UnavailableAttackMachine,
  UnavailableBrowserRuntime,
  type AttackMachinePort,
  type BrowserRuntimePort,
} from './backends';

/** The allowed interface handles a Solver is given — a strict subset scoped by the
 *  task's validated specialization. Requesting a handle that was not granted is a
 *  hard error; using a granted-but-unavailable backend blocks honestly. */
export interface AllowedInterfaces {
  granted(): readonly string[];
  has(id: string): boolean;
  browser(): BrowserRuntimePort;
  attackMachine(): AttackMachinePort;
}

export interface AllowedInterfaceBackends {
  browser?: BrowserRuntimePort;
  attackMachine?: AttackMachinePort;
}

export class DefaultAllowedInterfaces implements AllowedInterfaces {
  private readonly grantedIds: ReadonlySet<string>;
  private readonly browserPort: BrowserRuntimePort;
  private readonly attackPort: AttackMachinePort;

  constructor(grantedIds: readonly string[], backends: AllowedInterfaceBackends = {}) {
    this.grantedIds = new Set(grantedIds);
    this.browserPort = backends.browser ?? new UnavailableBrowserRuntime();
    this.attackPort = backends.attackMachine ?? new UnavailableAttackMachine();
  }

  granted(): readonly string[] {
    return [...this.grantedIds];
  }

  has(id: string): boolean {
    return this.grantedIds.has(id);
  }

  browser(): BrowserRuntimePort {
    if (!this.grantedIds.has('browser')) {
      throw new ValidationError('interface handle not granted: browser', 'INTERFACE_NOT_GRANTED');
    }
    return this.browserPort;
  }

  attackMachine(): AttackMachinePort {
    if (!this.grantedIds.has('attack-machine')) {
      throw new ValidationError(
        'interface handle not granted: attack-machine',
        'INTERFACE_NOT_GRANTED',
      );
    }
    return this.attackPort;
  }
}
