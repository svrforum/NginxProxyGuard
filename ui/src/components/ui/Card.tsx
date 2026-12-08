import { createElement, type HTMLAttributes, type ReactNode, type Ref } from 'react';
import { cx } from './cx';

type CardElement = 'div' | 'section' | 'article' | 'aside' | 'form' | 'ul' | 'ol' | 'li';

export interface CardProps extends HTMLAttributes<HTMLElement> {
  /** Element to render. Default `div`. */
  as?: CardElement;
  /** Inner padding: 0 / 16 / 24 px. Default `md`. */
  padding?: 'none' | 'sm' | 'md';
  ref?: Ref<HTMLElement>;
}

const paddings = { none: '', sm: 'p-4', md: 'p-6' } as const;

/**
 * White block on the page background. No shadow; the transparent border keeps
 * an outline in forced-colours mode. Sets the `.surface` scope, so controls,
 * chips and wells inside it use their in-surface shades.
 */
export function Card({ as = 'div', padding = 'md', className, ...rest }: CardProps) {
  return createElement(as, {
    ...rest,
    className: cx('surface min-w-0 rounded-card border border-transparent bg-surface', paddings[padding], className),
  });
}

export interface CardHeaderProps extends Omit<HTMLAttributes<HTMLDivElement>, 'title'> {
  title: ReactNode;
  description?: ReactNode;
  /** Right slot: a caption ("Last 24 hours") or a small action. Plain text is styled as a caption. */
  action?: ReactNode;
  /** Heading level for the title. Default 2. */
  level?: 2 | 3 | 4;
}

export function CardHeader({ title, description, action, level = 2, className, ...rest }: CardHeaderProps) {
  return (
    <div {...rest} className={cx('flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1', className)}>
      <div className="min-w-0 flex-1 basis-40">
        {createElement(`h${level}`, { className: 'text-title-2 text-fg' }, title)}
        {description && <p className="mt-0.5 text-caption text-fg-subtle">{description}</p>}
      </div>
      {action && <div className="min-w-0 max-w-full text-caption text-fg-subtle">{action}</div>}
    </div>
  );
}
