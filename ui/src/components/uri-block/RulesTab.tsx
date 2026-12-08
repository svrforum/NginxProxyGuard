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
          <DataTable className="min-w-[680px]">
            <thead>
              <tr className="whitespace-nowrap">
                <th>{t('uriBlock.table.status')}</th>
                <th className="w-full">{t('uriBlock.table.host')}</th>
                <th>{t('uriBlock.table.rules')}</th>
                <th>{t('uriBlock.table.settings')}</th>
                <th className="text-end">{t('uriBlock.table.actions')}</th>
              </tr>
            </thead>
            <tbody>
              {filteredBlocks.map((block) => {
                const on = block.enabled && block.host_enabled;
                return (
                  <tr key={block.id} className="cursor-pointer" onClick={() => onOpenHostModal(block)}>
                    <td onClick={(e) => e.stopPropagation()}>
                      <Switch
                        checked={on}
                        onChange={() => onToggleEnabled(block)}
                        disabled={updateIsPending}
                        aria-label={`${t('uriBlock.hostModal.enableBlocking')}: ${block.domain_names[0]}`}
                        title={on ? t('common:status.enabled') : t('common:status.disabled')}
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
                          +{block.domain_names.length - 1} {t('uriBlock.moreHosts')}
                        </div>
                      )}
                    </td>
                    <td className="whitespace-nowrap">
                      <Badge>
                        {block.rules.filter((r) => r.enabled).length} {t('uriBlock.rulesCount')}
                      </Badge>
                    </td>
                    <td>
                      <div className="flex flex-wrap items-center gap-1.5">
                        {block.exception_ips.length > 0 && (
                          <Badge>
                            {block.exception_ips.length} {t('uriBlock.exceptions')}
                          </Badge>
                        )}
                        {block.allow_private_ips && <Badge>{t('uriBlock.privateAllowed')}</Badge>}
                      </div>
                    </td>
                    <td onClick={(e) => e.stopPropagation()}>
                      <div className="flex items-center justify-end gap-1">
                        <IconButton
                          variant="ghost"
                          size="sm"
                          icon={<IconEdit />}
                          aria-label={t('common:buttons.edit')}
                          title={t('common:buttons.edit')}
                          onClick={() => onOpenHostModal(block)}
                        />
                        <Menu
                          trigger={
                            <IconButton
                              variant="ghost"
                              size="sm"
                              icon={<IconMore />}
                              aria-label={t('bannedIp.bulk.moreActions')}
                              title={t('bannedIp.bulk.moreActions')}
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
