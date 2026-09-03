import { BackendUnavailableError } from '@xlayer/contracts';

/** External Browser Runtime. In this build it is an unavailable external
 *  dependency: every operation blocks honestly rather than fabricating success. */
export interface BrowserRuntimePort {
  readonly kind: 'browser-runtime';
  open(url: string): Promise<never>;
  available(): boolean;
}

/** External Attack Machine. Also an unavailable external dependency here. */
export interface AttackMachinePort {
  readonly kind: 'attack-machine';
  run(action: string, params?: Record<string, unknown>): Promise<never>;
  available(): boolean;
}

export class UnavailableBrowserRuntime implements BrowserRuntimePort {
  readonly kind = 'browser-runtime' as const;
  available(): boolean {
    return false;
  }
  async open(_url: string): Promise<never> {
    throw new BackendUnavailableError('browser-runtime', 'no external Browser Runtime bound');
  }
}

export class UnavailableAttackMachine implements AttackMachinePort {
  readonly kind = 'attack-machine' as const;
  available(): boolean {
    return false;
  }
  async run(_action: string, _params?: Record<string, unknown>): Promise<never> {
    throw new BackendUnavailableError('attack-machine', 'no external Attack Machine bound');
  }
}
