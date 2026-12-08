export type ClassValue = string | false | null | undefined | 0;

/** Joins class names, skipping falsy parts: cx('a', cond && 'b', className). */
export function cx(...parts: ClassValue[]): string {
  return parts.filter(Boolean).join(' ');
}
