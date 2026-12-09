import { cx } from './cx';

export type FieldSize = 'sm' | 'md';

/** True when the control should look invalid: the `invalid` prop or an aria-invalid set by Field. */
export function isInvalid(invalid: boolean | undefined, ariaInvalid: unknown): boolean {
  return Boolean(invalid) || ariaInvalid === true || ariaInvalid === 'true';
}

/**
 * Shared look of Input, Textarea and Select: surface fill, 1px control border
 * (3.1:1 on surface), 16px text below 640px so iOS does not zoom, accent border
 * plus a 1px-offset ring on focus.
 */
export function fieldClasses(size: FieldSize, invalid: boolean, multiline = false): string {
  return cx(
    'w-full min-w-0 border bg-surface text-fg placeholder:text-fg-subtle',
    'text-base leading-[1.4] transition-[border-color] duration-150 ease-out',
    'focus-visible:outline-offset-1',
    'disabled:cursor-not-allowed disabled:border-subtle disabled:bg-control disabled:text-fg-disabled',
    // An invalid control keeps room below it when focus scrolls it into view,
    // so its error line is not left under a dialog's footer.
    invalid ? 'scroll-mb-16 border-danger' : 'border-control focus-visible:border-accent',
    size === 'sm' ? 'rounded-control-sm px-3 sm:text-[0.8125rem]' : 'rounded-control px-3 sm:text-[0.9375rem]',
    multiline ? (size === 'sm' ? 'py-1.5' : 'py-2.5') : size === 'sm' ? 'h-8' : 'h-10',
  );
}
