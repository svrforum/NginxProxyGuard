import type { ReactNode } from 'react';
import { Card, StatCard, cx } from '../ui';

export interface StatItem {
  key: string;
  label: ReactNode;
  value: ReactNode;
  tone?: 'default' | 'success' | 'warning' | 'danger';
}

const valueTone: Record<NonNullable<StatItem['tone']>, string> = {
  default: 'text-fg',
  success: 'text-success',
  warning: 'text-warning',
  danger: 'text-danger',
};

/**
 * The summary numbers above a log table. From 640px up they are stat cards in
 * `gridClassName`; on a phone the same numbers are one compact card, label and
 * number on one line, two per row, so the log itself starts on the first screen.
 */
export function StatStrip({ items, gridClassName }: { items: StatItem[]; gridClassName: string }) {
  if (items.length === 0) return null;
  return (
    <>
      <div className={cx('hidden sm:grid', gridClassName)}>
        {items.map((item) => (
          <StatCard key={item.key} label={item.label} value={item.value} tone={item.tone} />
        ))}
      </div>
      <Card padding="none" className="sm:hidden">
        <dl className="grid grid-cols-2 gap-x-4 px-4 py-2">
          {items.map((item) => (
            <div
              key={item.key}
              className="flex min-w-0 items-baseline justify-between gap-2 py-1.5 [&:last-child:nth-child(odd)]:col-span-2"
            >
              <dt className="min-w-0 truncate text-caption text-fg-muted">{item.label}</dt>
              <dd className={cx('shrink-0 text-label font-bold tabular-nums', valueTone[item.tone ?? 'default'])}>
                {item.value}
              </dd>
            </div>
          ))}
        </dl>
      </Card>
    </>
  );
}
