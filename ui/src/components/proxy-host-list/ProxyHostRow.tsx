import { memo } from 'react';
import { useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router-dom';
import type { ProxyHost } from '../../types/proxy-host';
import type { TabType } from '../proxy-host/types';
import { usePermissions } from '../../hooks/usePermissions';
import {
  IconBan,
  IconButton,
  IconCheckCircle,
  IconCopy,
  IconEdit,
  IconEye,
  IconLogs,
  IconMore,
  IconStar,
  IconTrash,
  ListRow,
  Menu,
  MenuItem,
  MenuSeparator,
  Switch,
  cx,
} from '../ui';
import { Destination, FeatureBadges, HostNames, HostState, type HealthDot } from './ProxyHostRowParts';

// One host in the list. Splitting the row out lets `React.memo` skip
// re-renders on hosts whose props didn't change — searches and toggles on
// 200+ host lists noticeably stutter without it.
//
// Layout: below the container's 3xl width the row stacks (names, features,
// then state on the left and the controls on the right); from 3xl it is one
// line of five columns as in the reference.

interface ProxyHostRowProps {
  host: ProxyHost;
  healthStatus: HealthDot;
  togglePending: boolean;
  /** Just created or cloned: tinted for a moment so the eye finds it. */
  highlighted?: boolean;
  /** Name of the attached access list, when known. */
  accessListName?: string;
  onEdit: (host: ProxyHost, tab?: TabType) => void;
  onDelete: (id: string) => void;
  onToggle: (host: ProxyHost) => void;
  onClone: (host: ProxyHost) => void;
  onTestConfig: (host: ProxyHost) => void;
  onCheckHealth: (hostId: string) => void;
  onFavorite: (hostId: string) => void;
  onTagClick: (tag: string) => void;
}

function ProxyHostRowImpl({
  host,
  healthStatus,
  togglePending,
  highlighted = false,
  accessListName,
  onEdit,
  onDelete,
  onToggle,
  onClone,
  onTestConfig,
  onCheckHealth,
  onFavorite,
  onTagClick,
}: ProxyHostRowProps) {
  const { t } = useTranslation(['proxyHost', 'common']);
  // Write affordances follow the role, so a read-only user is not offered actions
  // the server will refuse. (#222)
  const { can } = usePermissions();
  const canWrite = can('proxy:write');
  const canDelete = can('proxy:delete');
  const canReadLogs = can('logs:read');
  const canReadWAF = can('waf:read');
  const navigate = useNavigate();
  const logsPath = `/logs/${host.proxy_type === 'stream' ? 'stream' : 'access'}?host=${encodeURIComponent(host.domain_names[0] ?? '')}`;
  const noPermission = t('common:noPermission');
  const favoriteLabel = host.is_favorite ? t('actions.unfavorite') : t('actions.favorite');

  return (
    <ListRow
      as="li"
      interactive={false}
      data-testid="proxy-host-row"
      data-host-id={host.id}
      data-highlighted={highlighted || undefined}
      className={cx(
        'grid grid-cols-[32px_minmax(0,1fr)_auto] items-center gap-x-3 gap-y-2 py-3 ps-2.5 pe-3',
        '@3xl:grid-cols-[32px_minmax(0,1.5fr)_minmax(0,1.1fr)_96px_auto] @3xl:gap-x-4 @3xl:pe-3.5',
        // The tint fades out (instantly with reduced motion).
        'motion-safe:transition-[background-color] motion-safe:duration-700 motion-safe:ease-out',
        highlighted && 'bg-accent-subtle',
      )}
    >
      {/* -mt aligns the 18px star with the first line of the name. */}
      <button
        type="button"
        onClick={() => onFavorite(host.id)}
        disabled={!canWrite}
        aria-label={favoriteLabel}
        title={canWrite ? favoriteLabel : noPermission}
        className={cx(
          'col-start-1 row-start-1 -mt-[5px] grid size-8 place-items-center self-start rounded-control-sm',
          'transition-[background-color,color] duration-150 ease-out enabled:hover:bg-hover disabled:cursor-not-allowed',
          // The empty star uses the control-border shade: 3:1 on the card, as a control needs.
          host.is_favorite ? 'text-warning' : 'text-[var(--border-control)] enabled:hover:text-warning',
        )}
      >
        <IconStar size={18} fill={host.is_favorite ? 'currentColor' : 'none'} />
      </button>

      <div className="col-span-2 col-start-2 min-w-0 @3xl:col-span-1">
        <HostNames host={host} />
        <Destination host={host} health={healthStatus} onCheckHealth={onCheckHealth} onTagClick={onTagClick} />
      </div>

      <FeatureBadges
        host={host}
        accessListName={accessListName}
        onEdit={onEdit}
        className="col-span-2 col-start-2 @3xl:col-span-1 @3xl:col-start-3"
      />

      <HostState host={host} onEdit={onEdit} className="col-start-2 @3xl:col-start-4" />

      <div className="col-start-3 flex items-center justify-end gap-1 @3xl:col-start-5">
        {/* A host whose config failed shows the error instead of the switch, as before. */}
        {host.config_status !== 'error' && (
          <Switch
            checked={host.enabled}
            onChange={() => onToggle(host)}
            disabled={togglePending || !canWrite}
            aria-label={t('actions.toggleEnable')}
            title={canWrite ? (host.enabled ? t('actions.disable') : t('actions.enable')) : noPermission}
            className="me-1.5"
          />
        )}
        {/* A role that may not change hosts can still open one, read-only. */}
        <IconButton
          variant="ghost"
          size="sm"
          icon={canWrite ? <IconEdit /> : <IconEye />}
          aria-label={canWrite ? t('actions.edit') : t('common:buttons.view')}
          title={canWrite ? t('actions.edit') : t('common:buttons.view')}
          onClick={() => onEdit(host)}
        />
        <Menu
          trigger={
            <IconButton
              variant="ghost"
              size="sm"
              icon={<IconMore />}
              aria-label={t('actions.more')}
              title={canWrite || canDelete || canReadLogs ? t('actions.more') : noPermission}
              disabled={!canWrite && !canDelete && !canReadLogs}
            />
          }
        >
          <MenuItem
            icon={<IconLogs />}
            disabled={!canReadLogs}
            title={canReadLogs ? undefined : noPermission}
            onSelect={() => navigate(logsPath)}
          >
            {t('actions.viewLogs')}
          </MenuItem>
          {host.proxy_type !== 'stream' && (
            <MenuItem
              icon={<IconBan />}
              disabled={!canReadWAF}
              title={canReadWAF ? undefined : noPermission}
              onSelect={() => {
                // A wildcard is no domain a visitor opened.
                const domain = host.domain_names.find((d) => !d.startsWith('*'));
                navigate(domain ? `/waf/block-check?host=${encodeURIComponent(domain)}` : '/waf/block-check');
              }}
            >
              {t('actions.whyBlocked')}
            </MenuItem>
          )}
          <MenuItem
            icon={<IconCheckCircle />}
            disabled={!canWrite}
            title={canWrite ? undefined : noPermission}
            onSelect={() => onTestConfig(host)}
          >
            {t('actions.testConfig')}
          </MenuItem>
          <MenuItem
            icon={<IconCopy />}
            disabled={!canWrite}
            title={canWrite ? undefined : noPermission}
            onSelect={() => onClone(host)}
          >
            {t('actions.clone')}
          </MenuItem>
          <MenuSeparator />
          <MenuItem
            icon={<IconTrash />}
            danger
            disabled={!canDelete}
            title={canDelete ? undefined : noPermission}
            onSelect={() => onDelete(host.id)}
          >
            {t('actions.delete')}
          </MenuItem>
        </Menu>
      </div>
    </ListRow>
  );
}

export const ProxyHostRow = memo(ProxyHostRowImpl);
