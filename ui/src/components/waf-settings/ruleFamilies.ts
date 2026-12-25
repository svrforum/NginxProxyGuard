import type { TFunction } from 'i18next';
import type { WAFRule } from '../../types/waf';

/** What a group of rules looks for, in words; the rule set's own name for one that is not known. */
export const familyName = (t: TFunction, id: string, name: string): string => t(`waf:family.${id}`, { defaultValue: name });

const isOff = (rule: WAFRule) => !rule.enabled || !!rule.globally_disabled || !!rule.exclusions?.length;

interface Category {
  rules?: WAFRule[];
}

/**
 * The groups with the rules that look at a request. About a third of the rule
 * set only steers it, and is counted instead of listed; one that somebody has
 * switched off stays, so that it can be switched on again.
 */
export function withoutControlRules<C extends Category>(categories: C[] | undefined): { categories: C[]; hidden: number } {
  let hidden = 0;
  const kept = (categories ?? []).map((category) => {
    const rules = (category.rules ?? []).filter((rule) => !rule.control || isOff(rule));
    hidden += (category.rules?.length ?? 0) - rules.length;
    return { ...category, rules, rule_count: rules.length };
  });
  return { categories: kept, hidden };
}
