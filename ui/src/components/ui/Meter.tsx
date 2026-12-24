import { useId, type HTMLAttributes, type ReactNode } from 'react';
import { cx } from './cx';

export interface MeterProps extends HTMLAttributes<HTMLDivElement> {
  label: ReactNode;
  icon?: ReactNode;
  /** 0–100. */
  value: number;
  /** Number shown next to the bar. Default `value` with one decimal and a %. */
  valueText?: string;
  /** Detail on the right ("7.3 / 14.9 GB"). */
  detail?: ReactNode;
  /** Default `accent`; warning/danger also colour the number. */
  tone?: 'accent' | 'warning' | 'danger';
}

const fills = { accent: 'bg-accent', warning: 'bg-warning', danger: 'bg-danger' } as const;
const numbers = { accent: 'text-fg', warning: 'text-warning', danger: 'text-danger' } as const;

/** Labelled bar with the number always next to it (colour is never the only signal). */
export function Meter({ label, icon, value, valueText, detail, tone = 'accent', className, ...rest }: MeterProps) {
  const labelId = useId();
  const pct = Math.min(100, Math.max(0, Number.isFinite(value) ? value : 0));
  const text = valueText ?? `${pct.toFixed(1)}%`;
  // Narrow container: label and number on one line, the bar under them, the
  // detail under the bar. From ~22rem (15rem without detail) it is one row.
  // (Class names are spelled out so Tailwind's scanner finds them.)
  const reset = detail != null ? '@[22rem]:col-auto @[22rem]:row-auto' : '@[15rem]:col-auto @[15rem]:row-auto';
  return (
    <div {...rest} className={cx('@container min-w-0', className)}>
      <div
        className={cx(
          'grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-1.5 text-sm',
          detail != null
            ? '@[22rem]:grid-cols-[76px_minmax(0,1fr)_minmax(52px,max-content)_minmax(0,104px)]'
            : '@[15rem]:grid-cols-[76px_minmax(0,1fr)_minmax(52px,max-content)]',
        )}
      >
        <span id={labelId} className={cx('col-start-1 row-start-1 flex min-w-0 items-center gap-2 font-medium text-fg-muted', reset)}>
          {icon && (
            <span aria-hidden="true" className="inline-flex shrink-0 text-fg-subtle [&>svg]:size-4">
              {icon}
            </span>
          )}
          <span className="min-w-0 break-words">{label}</span>
        </span>
        <span
          role="meter"
          aria-labelledby={labelId}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={pct}
          aria-valuetext={text}
          className={cx('col-span-2 row-start-2 block h-2 overflow-hidden rounded-full bg-chip', reset)}
        >
          <span className={cx('block h-full rounded-full', fills[tone])} style={{ width: `${pct}%` }} />
        </span>
        <b className={cx('col-start-2 row-start-1 text-end font-bold tabular-nums', numbers[tone], reset)}>{text}</b>
        {detail != null && (
          <span className={cx('col-span-2 row-start-3 min-w-0 text-fg-subtle tabular-nums', reset)}>{detail}</span>
        )}
      </div>
    </div>
  );
}
