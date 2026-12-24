import { ApiError } from '../api/client';

/**
 * A failed request in a page's own words: t(`page.errors.${words.code}`, words).
 * It holds the server's code, the values the server names, and as defaultValue
 * its own sentence, for a code the page has no words for.
 */
export function errorWords(error: unknown): Record<string, string> {
  const api = error instanceof ApiError ? error : null;
  return {
    ...api?.params,
    code: api?.code || 'unknown',
    defaultValue: error instanceof Error ? error.message : String(error),
  };
}
