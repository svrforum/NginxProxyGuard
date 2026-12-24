import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import type { URIBlockWithHost } from '../../api/security';
import {
  Badge,
  Button,
  Card,
  DataTable,
  EmptyState,
  IconBan,
  IconButton,
  IconEdit,
  IconMore,
  IconPlus,
  IconTrash,
  Menu,
  MenuItem,
  Select,
  Switch,
} from '../ui';
import { usePermissions } from '../../hooks/usePermissions';

interface RulesTabProps {
  hostFilter: string;
  setHostFilter: (v: string) => void;
  hosts: string[];
  filteredBlocks: URIBlockWithHost[];
  updateIsPending: boolean;
  deleteIsPending: boolean;
  onToggleEnabled: (block: URIBlockWithHost) => void;
  onOpenHostModal: (block: URIBlockWithHost) => void;
  onDeleteBlock: (block: URIBlockWithHost) => void;
  /** Opens "add host"; absent when every host already has a URI block. */
  onAddHost?: () => void;
}

export function RulesTab({
  hostFilter,
  setHostFilter,
  hosts,
  filteredBlocks,
  updateIsPending,
  deleteIsPending,
  onToggleEnabled,
  onOpenHostModal,
  onDeleteBlock,
  onAddHost,
}: RulesTabProps) {
  const { t } = useTranslation(['waf', 'common']);
  const filterId = useId();
  // A host's URI block belongs to the host: proxy:write changes it, proxy:delete
  // removes it. A viewer still opens it from the name to read it. (#222)
  const { can } = usePermissions();
  const canWrite = can('proxy:write');
  const canDelete = can('proxy:delete');
  const noPermission = t('common:noPermission');

  return (
    <Card padding="none" className="flex flex-col gap-2 pt-4 pb-2">
      <div className="flex flex-wrap items-center gap-2 px-4">
        <label htmlFor={filterId} className="text-label whitespace-nowrap text-fg-muted">
          {t('uriBlock.table.host')}
        </label>
        <span className="inline-block w-64 max-w-full">
          <Select id={filterId} size="sm" value={hostFilter} onChange={(e) => setHostFilter(e.target.value)}>
            <option value="all">{t('uriBlock.filters.allHosts')}</option>
            {hosts.map((host) => (
              <option key={host} value={host}>
                {host}
              </option>
            ))}
          </Select>
        </span>
      </div>

      {filteredBlocks.length === 0 ? (
        <EmptyState
          icon={<IconBan />}
          title={t('uriBlock.empty.title')}
          description={t('uriBlock.empty.description')}
          action={
            onAddHost && (
              <Button leadingIcon={<IconPlus />} onClick={onAddHost}>
                {t('uriBlock.addHost')}
              </Button>
            )
          }
        />
      ) : (
        <div className="px-1">
          {/* @container: on a narrow card the rule count and settings move under the name. */}
          <DataTable wrapperClassName="@container">
            <thead>
              <tr className="whitespace-nowrap">
                <th>{t('uriBlock.table.status')}</th>
                <th className="w-full">{t('uriBlock.table.host')}</th>
                <th className="hidden @2xl:table-cell">{t('uriBlock.table.rules')}</th>
                <th className="hidden @2xl:table-cell">{t('uriBlock.table.settings')}</th>
                <th className="text-end">{t('uriBlock.table.actions')}</th>
              </tr>
            </thead>
            <tbody>
              {filteredBlocks.map((block) => {
                const on = block.enabled && block.host_enabled;
                const rulesBadge = (
                  <Badge>
                    {t('uriBlock.pathCount', { count: block.rules.filter((r) => r.enabled).length })}
                  </Badge>
                );
                const settingBadges = (
                  <>
                    {block.exception_ips.length > 0 && (
                      <Badge>
                        {t('uriBlock.exceptionCount', { count: block.exception_ips.length })}
                      </Badge>
                    )}
                    {block.allow_private_ips && <Badge>{t('uriBlock.privateAllowed')}</Badge>}
                  </>
                );
                return (
                  <tr key={block.id} className="cursor-pointer" onClick={() => onOpenHostModal(block)}>
                    <td onClick={(e) => e.stopPropagation()}>
                      <Switch
                        checked={on}
                        onChange={() => onToggleEnabled(block)}
                        disabled={updateIsPending || !canWrite}
                        aria-label={`${t('uriBlock.hostModal.enableBlocking')}: ${block.domain_names[0]}`}
                        title={!canWrite ? noPermission : on ? t('common:status.enabled') : t('common:status.disabled')}
                      />
                    </td>
                    <td className="max-w-0">
                      <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onOpenHostModal(block);
                          }}
                          className="min-w-0 truncate text-start font-semibold text-fg hover:underline"
                          title={block.domain_names[0]}
                        >
                          {block.domain_names[0]}
                        </button>
                        {!block.host_enabled && <Badge tone="warning">{t('uriBlock.hostDisabled')}</Badge>}
                      </div>
                      {block.domain_names.length > 1 && (
                        <div className="text-caption text-fg-subtle">
                          {t('uriBlock.moreDomains', { count: block.domain_names.length - 1 })}
                        </div>
                      )}
                      <div className="mt-1 flex flex-wrap items-center gap-1.5 @2xl:hidden">
                        {rulesBadge}
                        {settingBadges}
                      </div>
                    </td>
                    <td className="hidden whitespace-nowrap @2xl:table-cell">{rulesBadge}</td>
                    <td className="hidden @2xl:table-cell">
                      <div className="flex flex-wrap items-center gap-1.5">{settingBadges}</div>
                    </td>
                    <td onClick={(e) => e.stopPropagation()}>
                      <div className="flex items-center justify-end gap-1">
                        <IconButton
                          variant="ghost"
                          size="sm"
                          icon={<IconEdit />}
                          aria-label={t('common:buttons.edit')}
                          title={canWrite ? t('common:buttons.edit') : noPermission}
                          disabled={!canWrite}
                          onClick={() => onOpenHostModal(block)}
                        />
                        <Menu
                          trigger={
                            <IconButton
                              variant="ghost"
                              size="sm"
                              icon={<IconMore />}
                              aria-label={t('bannedIp.bulk.moreActions')}
                              title={canDelete ? t('bannedIp.bulk.moreActions') : noPermission}
                              disabled={!canDelete}
                            />
                          }
                        >
                          <MenuItem icon={<IconTrash />} danger disabled={deleteIsPending} onSelect={() => onDeleteBlock(block)}>
                            {t('common:buttons.delete')}
                          </MenuItem>
                        </Menu>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </DataTable>
        </div>
      )}
    </Card>
  );
}
