import type { HTMLAttributes, ReactNode } from 'react';
import { buttonClasses } from './buttonStyles';
import { cx } from './cx';
import { IconButton } from './IconButton';
import { IconChevronLeft, IconChevronRight } from './icons';

export interface PaginationLabels {
  /** aria-label of the <nav>. */
  nav: string;
  previous: string;
  next: string;
}

export interface PaginationProps extends Omit<HTMLAttributes<HTMLDivElement>, 'onChange'> {
  /** 1-based. */
  page: number;
  totalPages: number;
  onPageChange: (page: number) => void;
  /** Left side, already formatted ("1–20 of 57"). */
  summary?: ReactNode;
  /** Translated names for the controls. */
  labels: PaginationLabels;
}

type Slot = number | 'gap-start' | 'gap-end';

function slots(page: number, total: number): Slot[] {
  if (total <= 7) return Array.from({ length: total }, (_, i) => i + 1);
  const from = Math.max(2, Math.min(page - 1, total - 4));
  const to = Math.min(total - 1, Math.max(page + 1, 5));
  const out: Slot[] = [1];
  if (from > 2) out.push('gap-start');
  for (let p = from; p <= to; p++) out.push(p);
  if (to < total - 1) out.push('gap-end');
  out.push(total);
  return out;
}

/** List footer: summary on the left, previous / page numbers / next on the right. */
export function Pagination({ page, totalPages, onPageChange, summary, labels, className, ...rest }: PaginationProps) {
  const total = Math.max(1, totalPages);
  return (
    <div {...rest} className={cx('flex flex-wrap items-center justify-between gap-3 px-1 text-sm text-fg-subtle', className)}>
      <span className="tabular-nums">{summary}</span>
      <nav aria-label={labels.nav} className="flex items-center gap-1">
        <IconButton
          variant="ghost"
          size="sm"
          aria-label={labels.previous}
          icon={<IconChevronLeft />}
          disabled={page <= 1}
          onClick={() => onPageChange(page - 1)}
        />
        {slots(page, total).map((s) =>
          typeof s === 'number' ? (
            <button
              key={s}
              type="button"
              aria-current={s === page ? 'page' : undefined}
              onClick={() => s !== page && onPageChange(s)}
              className={cx(
                buttonClasses({ variant: s === page ? 'secondary' : 'ghost', size: 'sm', iconOnly: true }),
                'tabular-nums',
              )}
            >
              {s}
            </button>
          ) : (
            <span key={s} aria-hidden="true" className="w-6 text-center text-fg-subtle">
              …
            </span>
          ),
        )}
        <IconButton
          variant="ghost"
          size="sm"
          aria-label={labels.next}
          icon={<IconChevronRight />}
          disabled={page >= total}
          onClick={() => onPageChange(page + 1)}
        />
      </nav>
    </div>
  );
}
