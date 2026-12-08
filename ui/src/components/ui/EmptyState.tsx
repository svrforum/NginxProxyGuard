import type { ComponentPropsWithRef, ReactNode } from 'react';
import { cx } from './cx';

export interface EmptyStateProps extends Omit<ComponentPropsWithRef<'div'>, 'title'> {
  icon?: ReactNode;
  title: ReactNode;
  description?: ReactNode;
  /** Usually one Button. */
  action?: ReactNode;
}

export function EmptyState({ icon, title, description, action, className, ...rest }: EmptyStateProps) {
  return (
    <div {...rest} className={cx('flex flex-col items-center gap-3 px-6 py-10 text-center', className)}>
      {icon && (
        <span aria-hidden="true" className="grid size-12 place-items-center rounded-full bg-well text-fg-subtle [&>svg]:size-6">
          {icon}
        </span>
      )}
      <div className="flex max-w-sm flex-col gap-1">
        <p className="text-[0.9375rem] font-semibold text-fg">{title}</p>
        {description && <p className="text-caption text-fg-subtle">{description}</p>}
      </div>
      {action}
    </div>
  );
}
