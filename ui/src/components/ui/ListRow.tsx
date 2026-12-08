import { createElement, type ComponentPropsWithRef, type HTMLAttributes, type ReactNode, type Ref } from 'react';
import { Card, type CardProps } from './Card';
import { cx } from './cx';
import { IconChevronRight } from './icons';

/** A Card with no padding and an 8px inset, holding ListRows. */
export function List({ className, ...rest }: Omit<CardProps, 'padding'>) {
  return <Card padding="none" {...rest} className={cx('flex flex-col p-2', className)} />;
}

export interface ListRowProps extends HTMLAttributes<HTMLElement> {
  as?: 'div' | 'li' | 'article';
  /** Hover tint. Default true. */
  interactive?: boolean;
  ref?: Ref<HTMLElement>;
}

/** Row inside a List: 12px radius, hover bg-hover. Lay out the cells with className (grid or flex). */
export function ListRow({ as = 'div', interactive = true, className, ...rest }: ListRowProps) {
  return createElement(as, {
    ...rest,
    className: cx(
      'flex min-w-0 items-center gap-4 rounded-control px-3.5 py-3',
      interactive && 'transition-[background-color] duration-150 ease-out hover:bg-hover',
      className,
    ),
  });
}

export interface RowLinkProps extends ComponentPropsWithRef<'button'> {
  /** Current state shown on the right ("On", "2 entries", "Follows global"). */
  summary?: ReactNode;
}

/** Collapsed setting row that opens its detail: label left, state summary + chevron right. Use in `Section variant="rows"`. */
export function RowLink({ summary, className, children, type = 'button', ...rest }: RowLinkProps) {
  return (
    <button
      {...rest}
      type={type}
      className={cx(
        'flex min-h-12 w-full items-center justify-between gap-3 rounded-[10px] px-3.5 py-2 text-start',
        'text-[0.9375rem] leading-[1.3] font-semibold text-fg transition-[background-color] duration-150 ease-out',
        'enabled:hover:bg-hover disabled:cursor-not-allowed disabled:text-fg-disabled',
        className,
      )}
    >
      <span className="min-w-0">{children}</span>
      <span className="inline-flex shrink-0 items-center gap-2 text-sm font-normal text-fg-subtle">
        {summary}
        <IconChevronRight size={16} />
      </span>
    </button>
  );
}
