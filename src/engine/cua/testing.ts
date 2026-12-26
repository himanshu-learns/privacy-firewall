import type { AccessibilityEngineAdapter, VisualEngineAdapter } from '../gateway/types';
import type { CuaAdapterOptions } from './types';
import {
  __createAdapterWithInternalTestOverrides,
  SyntheticCuaAdapter,
} from './syntheticCuaAdapter';

export interface SyntheticCuaAdapterTestDeps extends CuaAdapterOptions {
  readonly visualAdapter?: VisualEngineAdapter;
  readonly accessibilityAdapter?: AccessibilityEngineAdapter;
}

/**
 * Test-only factory for deterministic unit and simulated-failure scenarios.
 * Intentionally NOT exported from `src/engine/cua/index.ts` or `src/engine/index.ts`
 * so the production `SyntheticCuaAdapter` constructor cannot accept arbitrary
 * adapter overrides (CUA-AUD-06).
 */
export function createSyntheticCuaAdapterForTesting(
  deps: SyntheticCuaAdapterTestDeps = {}
): SyntheticCuaAdapter {
  const { visualAdapter, accessibilityAdapter, ...options } = deps;
  return __createAdapterWithInternalTestOverrides(options, {
    visualAdapter,
    accessibilityAdapter,
  });
}
