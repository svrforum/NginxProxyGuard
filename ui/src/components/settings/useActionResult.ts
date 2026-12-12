import { useCallback, useEffect, useState } from 'react';

/** The outcome of a save, a reset or another action on a settings page. */
export interface ActionResult {
  type: 'success' | 'error';
  text: string;
  /** nginx's own line or another machine detail, shown in mono under the text. */
  details?: string;
}

/**
 * Holds the last result of an action. A success fades after a few seconds;
 * a failure stays until the next result or the operator closes it.
 */
export function useActionResult() {
  const [result, setResult] = useState<ActionResult | null>(null);
  useEffect(() => {
    if (result?.type !== 'success') return undefined;
    const timer = setTimeout(() => setResult(null), 4000);
    return () => clearTimeout(timer);
  }, [result]);
  const clear = useCallback(() => setResult(null), []);
  return [result, setResult, clear] as const;
}
