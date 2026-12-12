import type { ComponentPropsWithRef } from 'react';
import { cx } from './cx';

export type BadgeTone = 'neutral' | 'accent' | 'success' | 'warning' | 'danger';

export interface BadgeProps extends ComponentPropsWithRef<'span'> {
  /** Default `neutral`. Enabled features are neutral; colour tones are for state only. */
  tone?: BadgeTone;
  /** Leading 6px dot in the text colour. */
  dot?: boolean;
}

const tones: Record<BadgeTone, string> = {
  neutral: 'bg-chip text-fg-muted',
  accent: 'bg-accent-subtle text-accent',
  success: 'bg-success-subtle text-success',
  warning: 'bg-warning-subtle text-warning',
  danger: 'bg-danger-subtle text-danger',
};

export function Badge({ tone = 'neutral', dot = false, className, children, ...rest }: BadgeProps) {
  return (
    <span
      {...rest}
      className={cx(
        'inline-flex h-[22px] max-w-full shrink-0 items-center gap-[5px] whitespace-nowrap rounded-badge px-2 text-micro',
        tones[tone],
        className,
      )}
    >
      {dot && <span aria-hidden="true" className="size-1.5 shrink-0 rounded-full bg-current" />}
      {children}
    </span>
  );
}
