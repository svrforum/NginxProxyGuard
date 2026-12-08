import type { ComponentPropsWithRef, ReactNode } from 'react';
import { cx } from './cx';

export interface RadioCardProps extends Omit<ComponentPropsWithRef<'input'>, 'type' | 'title' | 'size'> {
  title: ReactNode;
  description?: ReactNode;
  checked: boolean;
}

/**
 * Option card for a radiogroup. Put several (same `name`) in a
 * `role="radiogroup"` grid. The real radio is visually hidden; the label keeps
 * `relative` so the hidden input stays inside it and focusing it does not
 * scroll the modal (#410).
 */
export function RadioCard({ title, description, checked, disabled, className, ...rest }: RadioCardProps) {
  return (
    <label
      className={cx(
        'relative flex min-w-0 flex-col gap-0.5 rounded-control border-[1.5px] px-4 py-3.5 text-start',
        'transition-[background-color,border-color] duration-150 ease-out',
        'has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-offset-2 has-[:focus-visible]:outline-accent',
        checked ? 'border-accent bg-accent-subtle' : 'border-subtle bg-surface',
        // :disabled, not the prop alone: a disabled fieldset around the cards greys them too.
        'cursor-pointer has-[:disabled]:cursor-not-allowed has-[:disabled]:opacity-60',
        className,
      )}
    >
      <input {...rest} type="radio" checked={checked} disabled={disabled} className="sr-only" />
      <span className="text-[0.9375rem] leading-[1.35] font-semibold text-fg">{title}</span>
      {description && <span className="text-caption text-fg-muted">{description}</span>}
    </label>
  );
}
