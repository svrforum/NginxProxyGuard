import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import type { AuthProvider } from '../../types/auth-provider';
import type { ProxyHost } from '../../types/proxy-host';
import { formatDateTime } from '../../utils/dateTime';
import {
  Badge,
  Button,
  IconButton,
  IconChevronRight,
  IconEdit,
  IconMore,
  IconTrash,
  List,
  ListRow,
  Menu,
  MenuItem,
  Skeleton,
  cx,
} from '../ui';
import { AuthProviderHosts } from './AuthProviderHosts';

const TYPE_LABEL: Record<string, string> = {
  authelia: 'form.typeAuthelia',
  authentik: 'form.typeAuthentik',
  custom: 'form.typeCustom',
};

interface AuthProviderRowProps {
  provider: AuthProvider;
  /** All proxy hosts; the row counts its own and the panel lists them. */
  hosts: ProxyHost[];
  isOpen: boolean;
  onToggle: () => void;
  onEdit: () => void;
  onDelete: () => void;
  deleting: boolean;
  canWrite: boolean;
}

/**
 * One auth provider in the list card. The summary (name, address, type,
 * container state, host count) is the button that opens the hosts panel;
 * Edit and the row menu sit on the right.
 */
export function AuthProviderRow({ provider, hosts, isOpen, onToggle, onEdit, onDelete, deleting, canWrite }: AuthProviderRowProps) {
  const { t } = useTranslation(['authProvider', 'common']);
  const panelId = useId();
  const count = hosts.filter((h) => h.auth_provider_id === provider.id).length;
  const failed = provider.last_reconcile_status === 'failed';
  const noPermission = t('common:noPermission');
  const editLabel = t('actions.edit');
  const reconcileTitle = failed
    ? provider.last_reconcile_error || t('reconcile.down')
    : [
        t('reconcile.syncedTitle'),
        provider.last_resolved_ip,
        provider.last_reconcile_at ? formatDateTime(provider.last_reconcile_at) : null,
      ]
        .filter(Boolean)
        .join(' · ');

  return (
    <li data-testid="auth-provider-row" className="flex min-w-0 flex-col">
      <div className="flex min-w-0 items-center gap-1 pe-1.5">
        <button
          type="button"
          onClick={onToggle}
          aria-expanded={isOpen}
          aria-controls={panelId}
          className="flex min-w-0 flex-1 items-start gap-2.5 rounded-control py-3 ps-2.5 pe-3 text-start transition-[background-color] duration-150 ease-out hover:bg-hover"
        >
          <IconChevronRight
            size={18}
            className={cx(
              'mt-0.5 text-fg-subtle transition-[rotate] duration-150 ease-out motion-reduce:transition-none',
              isOpen && 'rotate-90',
            )}
          />
          <span className="flex min-w-0 flex-1 flex-col gap-1">
            <span title={provider.name} className="truncate text-base leading-[1.35] font-semibold text-fg">
              {provider.name}
            </span>
            <span title={provider.provider_url} className="-mt-0.5 truncate font-mono text-sm text-fg-muted">
              {provider.provider_url}
            </span>
            <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <Badge>{t(TYPE_LABEL[provider.type] ?? 'form.typeCustom')}</Badge>
              {provider.container_name && (
                <Badge tone={failed ? 'danger' : 'success'} dot title={reconcileTitle}>
                  {failed ? t('reconcile.down') : provider.last_resolved_ip || t('reconcile.synced')}
                </Badge>
              )}
              <span className="text-sm text-fg-muted tabular-nums">
                {t('hosts.applied')} · {count}
              </span>
            </span>
          </span>
        </button>

        <div className="flex shrink-0 items-center gap-1">
          {/* Icon and word on a wide row, the named icon alone on a narrow one. */}
          <div className="hidden @3xl:block">
            <Button
              variant="ghost"
              size="sm"
              leadingIcon={<IconEdit />}
              onClick={onEdit}
              disabled={!canWrite}
              title={canWrite ? undefined : noPermission}
            >
              {editLabel}
            </Button>
          </div>
          <div className="@3xl:hidden">
            <IconButton
              variant="ghost"
              size="sm"
              icon={<IconEdit />}
              aria-label={editLabel}
              title={canWrite ? editLabel : noPermission}
              onClick={onEdit}
              disabled={!canWrite}
            />
          </div>
          <Menu
            trigger={
              <IconButton
                variant="ghost"
                size="sm"
                icon={<IconMore />}
                aria-label={t('actions.more')}
                title={canWrite ? t('actions.more') : noPermission}
                disabled={!canWrite}
              />
            }
          >
            <MenuItem icon={<IconTrash />} danger disabled={deleting} onSelect={onDelete}>
              {t('actions.delete')}
            </MenuItem>
          </Menu>
        </div>
      </div>

      {/* Closed, the panel is inert: its controls are out of the tab order as well as out of sight. */}
      <div
        id={panelId}
        inert={!isOpen}
        className={cx(
          'grid transition-[grid-template-rows] duration-200 ease-out motion-reduce:transition-none',
          isOpen ? 'grid-rows-[1fr]' : 'grid-rows-[0fr]',
        )}
      >
        <div className="overflow-hidden">
          <AuthProviderHosts providerId={provider.id} hosts={hosts} />
        </div>
      </div>
    </li>
  );
}

/** Placeholder rows with the real row's shape, so the page does not jump when the providers arrive. */
export function AuthProviderSkeleton({ rows = 2 }: { rows?: number }) {
  return (
    <List as="ul" aria-hidden="true">
      {Array.from({ length: rows }, (_, i) => (
        <ListRow key={i} as="li" interactive={false} className="items-start gap-2.5 ps-2.5">
          <Skeleton className="mt-0.5 size-[18px] rounded-full" />
          <div className="flex min-w-0 flex-1 flex-col gap-2">
            <Skeleton className="h-4 w-1/3" />
            <Skeleton className="h-3.5 w-1/2" />
            <Skeleton className="h-[18px] w-20" />
          </div>
          <Skeleton className="h-6 w-20" />
        </ListRow>
      ))}
    </List>
  );
}
