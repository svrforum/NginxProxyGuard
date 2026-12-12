import type { ComponentPropsWithRef, ReactNode } from 'react';
import { cx } from './cx';

export interface ChipProps extends ComponentPropsWithRef<'button'> {
  /** Toggle state (sets aria-pressed). Leave undefined for a chip that opens something (dropdown filter). */
  selected?: boolean;
  /** Number after the label. */
  count?: ReactNode;
  trailingIcon?: ReactNode;
}

/** Pill-shaped filter toggle. Selected chips switch to the inverse colours. */
export function Chip({ selected, count, trailingIcon, className, children, type = 'button', ...rest }: ChipProps) {
  return (
    <button
      {...rest}
      type={type}
      aria-pressed={selected}
      className={cx(
        'inline-flex h-8 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full px-3 text-[0.8125rem] leading-none',
        'transition-[background-color,color] duration-150 ease-out disabled:cursor-not-allowed disabled:text-fg-disabled',
        selected ? 'bg-inverse font-semibold text-on-inverse' : 'bg-control font-medium text-fg-muted enabled:hover:bg-control-hover',
        className,
      )}
    >
      {children}
      {/* fg-subtle here would drop to 4.4:1 on a dark in-surface chip, so counts stay fg-muted. */}
      {count != null && <span className="font-normal tabular-nums">{count}</span>}
      {trailingIcon && (
        <span aria-hidden="true" className="inline-flex shrink-0 [&>svg]:size-3.5">
          {trailingIcon}
        </span>
      )}
    </button>
  );
}
