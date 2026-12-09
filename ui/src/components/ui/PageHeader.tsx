import type { ComponentPropsWithRef, ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { useInRouterContext, useLocation } from 'react-router-dom';
import { usePermissions } from '../../hooks/usePermissions';
import { pageWriteArea } from '../../navigation';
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
  // The dev gallery renders headers outside the app's router and query client.
  const inApp = useInRouterContext();
  return (
    <header
      {...rest}
      className={cx('flex flex-wrap items-start justify-between gap-x-4 gap-y-3', className)}
    >
      {/* The text column gives way, so a long description wraps beside the
          actions instead of pushing them to a line of their own; the title
          line is as tall as a button, so the two sit level. */}
      <div className="min-w-0 flex-1 basis-64">
        <h1 className="flex min-h-10 flex-wrap items-center gap-2.5 text-title-1 text-fg">
          {title}
          {count != null && <Badge className="tabular-nums">{count}</Badge>}
          {inApp && <ReadOnlyBadge />}
        </h1>
        {description && <p className="mt-1 max-w-3xl text-fg-muted">{description}</p>}
      </div>
      {actions && <div className="flex max-w-full flex-wrap items-center gap-2">{actions}</div>}
    </header>
  );
}

/**
 * "Read-only" beside the title when the caller may open the page but not
 * change it: the area comes from the page's navigation entry, so no page has
 * to say it. Touch has no hover, so the disabled controls' reasons alone did
 * not tell a phone user why nothing could be changed.
 */
function ReadOnlyBadge() {
  const { t } = useTranslation('common');
  const { pathname } = useLocation();
  const { can, isLoading } = usePermissions();
  const area = pageWriteArea(pathname);
  if (!area || isLoading || can(`${area}:write`)) return null;
  return (
    <Badge data-testid="read-only-badge" title={t('noPermission')}>
      {t('readOnly')}
    </Badge>
  );
}
