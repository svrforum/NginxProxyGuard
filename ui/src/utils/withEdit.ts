/**
 * Adds a change to a settings page's pending edits. A field set back to its
 * saved value is no edit any more, so Save goes off again and leaving the page
 * asks nothing.
 */
export function withEdit<T extends object, K extends keyof T>(edits: T, saved: object | undefined, key: K, value: unknown): T {
  const next = { ...edits, [key]: value };
  const before = (saved as Record<PropertyKey, unknown> | undefined)?.[key];
  if (JSON.stringify(before) === JSON.stringify(value)) delete next[key];
  return next;
}
