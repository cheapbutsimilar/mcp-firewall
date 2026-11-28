import type { Engine, Rule } from '../types.js';
import { engine as exfiltration } from './exfiltration.js';
import { engine as obfuscation } from './obfuscation.js';
import { engine as promptInjection } from './prompt-injection.js';
import { engine as sandboxEscape } from './sandbox-escape.js';
import { engine as supplyChain } from './supply-chain.js';
import { engine as trustSignals } from './trust-signals.js';

/** The six detection engines, in report order. */
export const ENGINES: Engine[] = [promptInjection, obfuscation, supplyChain, exfiltration, sandboxEscape, trustSignals];

export const ALL_RULES: Rule[] = ENGINES.flatMap((e) => e.rules);

export function getRule(id: string): Rule | undefined {
  return ALL_RULES.find((r) => r.id === id);
}
