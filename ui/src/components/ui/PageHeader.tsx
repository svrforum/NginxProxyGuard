import type { ComponentPropsWithRef, ReactNode } from 'react';
import { Badge } from './Badge';
import { cx } from './cx';

export interface PageHeaderProps extends Omit<ComponentPropsWithRef<'header'>, 'title'> {
  title: ReactNode;
  /** Item count shown as a neutral badge after the title. */
  count?: ReactNode;
  description?: ReactNode;
  /** Right side. At most one primary Button. */
  actions?: ReactNode;
}

export function PageHeader({ title, count, description, actions, className, ...rest }: PageHeaderProps) {
  return (
    <header
      {...rest}
      className={cx('flex min-h-10 flex-wrap items-center justify-between gap-x-4 gap-y-3', className)}
    >
      <div className="min-w-0">
        <h1 className="flex flex-wrap items-center gap-2.5 text-title-1 text-fg">
          {title}
          {count != null && <Badge className="tabular-nums">{count}</Badge>}
        </h1>
        {description && <p className="mt-1 text-fg-muted">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </header>
  );
}
