import type { ReactNode } from 'react';
import { cx } from '../../ui';
import { CopyButton } from './CopyButton';

/**
 * Label / value grid of a log's fields. Two columns on a phone, four on a wider
 * dialog; `columns` replaces the wide-screen template (e.g. "sm:grid-cols-3").
 */
export function DetailGrid({ children, columns = 'sm:grid-cols-4' }: { children: ReactNode; columns?: string }) {
  return <dl className={cx('grid grid-cols-2 gap-x-6 gap-y-3', columns)}>{children}</dl>;
}

interface DetailItemProps {
  label: ReactNode;
  children: ReactNode;
  /** Monospace value (addresses, ids, paths). */
  mono?: boolean;
  /** Adds a copy button for this text. */
  copy?: string;
  /** Extra classes for the item (e.g. col-span). */
  className?: string;
}

/** One field: a caption label over its value. Long values wrap where they must (wrap-anywhere), not at every character. */
export function DetailItem({ label, children, mono = false, copy, className }: DetailItemProps) {
  return (
    <div className={cx('min-w-0', className)}>
      <dt className="text-caption text-fg-subtle">{label}</dt>
      <dd className="mt-0.5 flex min-w-0 items-start gap-1">
        <span className={cx('min-w-0 pt-0.5 text-sm text-fg', mono && 'wrap-anywhere font-mono')}>{children}</span>
        {copy && copy !== '-' && <CopyButton value={copy} />}
      </dd>
    </div>
  );
}

/** An inline form opened from the dialog (ban, block URI): a well under the field it acts on. */
export function ActionWell({ title, children }: { title: ReactNode; children: ReactNode }) {
  return (
    <div className="mt-3 flex flex-col gap-3 rounded-section bg-well p-4">
      <h4 className="text-label text-fg">{title}</h4>
      {children}
    </div>
  );
}
