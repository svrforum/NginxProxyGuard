import { createElement, useId, type HTMLAttributes, type ReactNode } from 'react';
import { cx } from './cx';

export interface SectionProps extends Omit<HTMLAttributes<HTMLElement>, 'title'> {
  title?: ReactNode;
  description?: ReactNode;
  /** Right slot next to the title: a Switch, SegmentedControl or small Button. */
  action?: ReactNode;
  /** `rows` drops the gap and tightens the padding for a list of RowLinks. */
  variant?: 'default' | 'rows';
  /** Heading level for the title. Default 3. */
  level?: 2 | 3 | 4;
}

/**
 * The 16px-radius white block used inside a modal body (on bg-page) or a page.
 * Sets the `.surface` scope like Card.
 */
export function Section({
  title,
  description,
  action,
  variant = 'default',
  level = 3,
  className,
  children,
  ...rest
}: SectionProps) {
  const headingId = useId();
  const hasHead = Boolean(title || action);
  return (
    <section
      aria-labelledby={title ? headingId : undefined}
      {...rest}
      className={cx(
        'surface flex min-w-0 flex-col rounded-section border border-transparent bg-surface',
        variant === 'rows' ? 'p-1.5' : 'gap-4 px-5 py-[18px]',
        className,
      )}
    >
      {hasHead && (
        <div className={cx('flex flex-wrap items-center justify-between gap-x-4 gap-y-2', variant === 'rows' && 'px-3.5 pt-3 pb-1')}>
          <div className="min-w-0 flex-1 basis-40">
            {title &&
              createElement(
                `h${level}`,
                { id: headingId, className: 'text-base leading-[1.35] font-bold tracking-[-0.01em] text-fg' },
                title,
              )}
            {description && <p className="mt-0.5 text-caption text-fg-subtle">{description}</p>}
          </div>
          {action && <div className="min-w-0 max-w-full">{action}</div>}
        </div>
      )}
      {children}
    </section>
  );
}
