import type { ReactNode } from 'react';
import { HelpTip } from '../../common/HelpTip';
import { cx } from '../../ui';

interface FilterFieldProps {
  /** id of the control the label names. */
  id: string;
  label: string;
  help?: string;
  className?: string;
  children: ReactNode;
}

/** A filter's label (with its help next to it, outside the label) above the control. */
export function FilterField({ id, label, help, className, children }: FilterFieldProps) {
  return (
    <div className={cx('flex min-w-0 flex-col gap-1.5', className)}>
      <div className="flex items-center gap-1.5">
        <label htmlFor={id} className="text-label text-fg-muted">
          {label}
        </label>
        {help && <HelpTip content={help} />}
      </div>
      {children}
    </div>
  );
}
