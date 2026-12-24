import type { WAFEventRule } from '../../../api/waf';

/**
 * The one argument every rule of the event matched in, '' when there is none or
 * several. The narrowest exception that lets the request through names it.
 */
export function matchedArgument(rules: WAFEventRule[]): string {
  const names = new Set(rules.map((r) => /within ARGS:([A-Za-z0-9_.[\]-]+)(?::|$)/.exec(r.data ?? '')?.[1] ?? ''));
  return names.size === 1 ? [...names][0] : '';
}
