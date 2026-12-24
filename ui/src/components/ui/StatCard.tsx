import type { ReactNode } from 'react';
import { Card, type CardProps } from './Card';
import { cx } from './cx';

export interface StatCardProps extends Omit<CardProps, 'padding' | 'title'> {
  label: ReactNode;
  value: ReactNode;
  /** Unit after the value ("MB", "ms", "%"). */
  unit?: ReactNode;
  /** Line under the value ("Last 24 hours"). */
  caption?: ReactNode;
  /** Badge at the right of the label, e.g. a warning Badge. */
  badge?: ReactNode;
  /** Colours the value when it needs attention. Default `default`. */
  tone?: 'default' | 'success' | 'warning' | 'danger';
}

const valueTones = {
  default: 'text-fg',
  success: 'text-success',
  warning: 'text-warning',
  danger: 'text-danger',
} as const;

/** Dashboard tile: label, big tabular number, caption. The colourful theme tints it, unless it has a tone. */
export function StatCard({ label, value, unit, caption, badge, tone = 'default', className, ...rest }: StatCardProps) {
  return (
    <Card {...rest} padding="none" className={cx('flex flex-col gap-1.5 px-[22px] py-5', tone === 'default' && 'hue-tile', className)}>
      <div className="flex items-center justify-between gap-2 text-sm leading-[1.4] font-medium text-fg-muted">
        <span className="min-w-0">{label}</span>
        {badge}
      </div>
      <div className={cx('hue-value text-[1.75rem] leading-[1.2] font-bold tracking-[-0.02em] tabular-nums', valueTones[tone])}>
        {value}
        {unit && (
          <small
            className={cx(
              'ms-0.5 text-base leading-none font-semibold tracking-normal',
              tone === 'default' ? 'text-fg-muted' : 'text-inherit',
            )}
          >
            {unit}
          </small>
        )}
      </div>
      {caption && <div className="text-caption text-fg-subtle">{caption}</div>}
    </Card>
  );
}
