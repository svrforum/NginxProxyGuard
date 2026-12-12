import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import type { AccessList } from '../../types/access';
import { DnsEntryStatusList } from '../common/dns/DnsEntryStatusList';
import { DnsLoginBypassWarning } from '../common/dns/DnsLoginBypassWarning';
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
import { itemKind, legacyEffect } from './accessListItems';

interface AccessListCardProps {
  list: AccessList;
  isOpen: boolean;
  onToggle: () => void;
  onEdit: () => void;
  onDelete: () => void;
  deleting: boolean;
  canWrite: boolean;
  /** Opens "Allow again" for a domain of this list. */
  onConfirmDns: (hostname: string) => void;
  /** Names of the hosts using the list; undefined when the role may not read hosts or they are not loaded. */
  usedBy?: string[];
}

/** Hosts named on the closed card; the rest are counted, and all are listed in the open panel. */
const USED_BY_SHOWN = 3;

/** Every host name, as chips in a box that scrolls on its own. `chip` is the chip's background for the surface it sits on. */
export function HostNames({ names, className, chip = 'bg-surface' }: { names: string[]; className?: string; chip?: string }) {
  return (
    <ul className={cx('flex flex-wrap gap-1.5 overflow-y-auto pe-1', className)}>
      {names.map((name, i) => (
        <li key={`${name}-${i}`} title={name} className={cx('max-w-full truncate rounded-badge px-1.5 py-0.5 font-mono text-caption text-fg', chip)}>
          {name}
        </li>
      ))}
    </ul>
  );
}

/**
 * One access list in the list card. The whole summary (name, description,
 * rule count, options) is the button that opens the rules and domains below;
 * Edit and the row menu sit on the right. Without access:write they are not
 * shown at all, as before.
 */
export function AccessListCard({ list, isOpen, onToggle, onEdit, onDelete, deleting, canWrite, onConfirmDns, usedBy }: AccessListCardProps) {
  const { t } = useTranslation(['accessControl', 'dnsEntries']);
  const panelId = useId();
  const items = list.items ?? [];
  const ruleCount = items.length;
  const ruleItems = items.filter((item) => itemKind(item) !== 'hostname');
  const domainItems = items.filter((item) => itemKind(item) === 'hostname');
  const needsReview = domainItems.some((item) => item.dns?.status === 'needs_review');
  const userCount = list.auth_users?.length ?? 0;
  const bypass = list.login_bypass_hosts;
  const editLabel = t('actions.edit');
  const usedShown = usedBy?.slice(0, USED_BY_SHOWN) ?? [];
  const usedMore = (usedBy?.length ?? 0) - usedShown.length;

  return (
    <li data-testid="access-list-row" className="flex min-w-0 flex-col">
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
            <span title={list.name} className="truncate text-base leading-[1.35] font-semibold text-fg">
              {list.name}
            </span>
            {list.description && (
              <span title={list.description} className="-mt-0.5 truncate text-sm text-fg-subtle">
                {list.description}
              </span>
            )}
            <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <span className="text-sm text-fg-muted tabular-nums">{t('list.rulesCount', { count: ruleCount })}</span>
              {needsReview && (
                <Badge tone="warning" dot>
                  {t('list.needsReview')}
                </Badge>
              )}
              {list.satisfy_any && <Badge>{t('list.satisfyAny')}</Badge>}
              {userCount > 0 && <Badge className="tabular-nums">{t('list.authUsers', { count: userCount })}</Badge>}
              {list.pass_auth && <Badge>{t('list.passAuth')}</Badge>}
            </span>
            {usedBy && (
              <span className="flex min-w-0 items-center gap-1.5 text-sm text-fg-muted">
                <span className="shrink-0 tabular-nums">
                  {usedBy.length > 0 ? t('list.usedBy', { count: usedBy.length }) : t('list.unused')}
                </span>
                {usedShown.length > 0 && (
                  <span title={usedShown.join(', ')} className="min-w-0 truncate font-mono text-caption text-fg-subtle">
                    {usedShown.join(', ')}
                  </span>
                )}
                {usedMore > 0 && (
                  <span className="shrink-0 text-caption text-fg-subtle tabular-nums">{t('list.moreHosts', { count: usedMore })}</span>
                )}
              </span>
            )}
          </span>
        </button>

        {canWrite && (
          <div className="flex shrink-0 items-center gap-1">
            {/* Icon and word on a wide row, the named icon alone on a narrow one. */}
            <div className="hidden @3xl:block">
              <Button variant="ghost" size="sm" leadingIcon={<IconEdit />} onClick={onEdit}>
                {editLabel}
              </Button>
            </div>
            <div className="@3xl:hidden">
              <IconButton variant="ghost" size="sm" icon={<IconEdit />} aria-label={editLabel} title={editLabel} onClick={onEdit} />
            </div>
            <Menu
              trigger={
                <IconButton
                  variant="ghost"
                  size="sm"
                  icon={<IconMore />}
                  aria-label={t('actions.more')}
                  title={t('actions.more')}
                />
              }
            >
              <MenuItem icon={<IconTrash />} danger disabled={deleting} onSelect={onDelete}>
                {t('actions.delete')}
              </MenuItem>
            </Menu>
          </div>
        )}
      </div>

      {/* Closed, the panel is inert: its buttons are out of the tab order as well as out of sight. */}
      <div
        id={panelId}
        inert={!isOpen}
        className={cx(
          'grid transition-[grid-template-rows] duration-200 ease-out motion-reduce:transition-none',
          isOpen ? 'grid-rows-[1fr]' : 'grid-rows-[0fr]',
        )}
      >
        <div className="overflow-hidden">
          <div className="mx-2.5 mt-0.5 mb-2.5 flex flex-col gap-4 rounded-control bg-well p-4">
            {ruleCount === 0 && <p className="text-sm text-fg-subtle">{t('list.rulesCount', { count: 0 })}</p>}
            {ruleItems.length > 0 && (
              <ul className="flex max-h-64 flex-col gap-1.5 overflow-y-auto pe-1">
                {ruleItems.map((item, index) => (
                  <li key={item.id || index} className="flex flex-wrap items-center gap-2 text-sm">
                    <Badge tone={item.directive === 'allow' ? 'success' : 'danger'}>
                      {item.directive === 'allow' ? t('form.allow') : t('form.deny')}
                    </Badge>
                    <span className="font-mono break-all text-fg">{item.address}</span>
                    {itemKind(item) === 'legacy' && (
                      <Badge tone="warning">
                        {legacyEffect(item) === 'deny_all' ? t('form.legacyDenyAll') : t('form.legacyIgnored')}
                      </Badge>
                    )}
                    {item.description && <span className="text-fg-subtle">- {item.description}</span>}
                  </li>
                ))}
              </ul>
            )}
            {domainItems.length > 0 && (
              <div className="flex flex-col gap-2">
                <h3 className="text-label text-fg-muted">{t('list.domainsTitle')}</h3>
                <div className="max-h-96 overflow-y-auto pe-1">
                  <DnsEntryStatusList
                    entries={domainItems.map((item) => ({
                      hostname: item.address,
                      description: item.description,
                      status: item.dns ?? null,
                    }))}
                    canConfirm={canWrite}
                    onConfirm={onConfirmDns}
                  />
                </div>
              </div>
            )}
            {bypass && <DnsLoginBypassWarning count={bypass.count} hosts={bypass.hosts} />}
            {usedBy && usedBy.length > 0 && (
              <div className="flex flex-col gap-2">
                <h3 className="text-label text-fg-muted">{t('list.usedByTitle')}</h3>
                <HostNames names={usedBy} className="max-h-48" />
              </div>
            )}
          </div>
        </div>
      </div>
    </li>
  );
}

/** Placeholder rows with the real row's shape, so the page does not jump when the lists arrive. */
export function AccessListSkeleton({ rows = 4 }: { rows?: number }) {
  return (
    <List as="ul" aria-hidden="true">
      {Array.from({ length: rows }, (_, i) => (
        <ListRow key={i} as="li" interactive={false} className="items-start gap-2.5 ps-2.5">
          <Skeleton className="mt-0.5 size-[18px] rounded-full" />
          <div className="flex min-w-0 flex-1 flex-col gap-2">
            <Skeleton className="h-4 w-2/5" />
            <div className="flex gap-1.5">
              <Skeleton className="h-[18px] w-14" />
              <Skeleton className="h-[18px] w-16" />
            </div>
          </div>
          <Skeleton className="h-6 w-20" />
        </ListRow>
      ))}
    </List>
  );
}
