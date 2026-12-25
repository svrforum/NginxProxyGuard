import { useTranslation } from 'react-i18next';
import { usePermissions } from '../../hooks/usePermissions';
import { ApplyAgain } from '../ApplyAgain';
import { ProxyHostGroupFilter } from './ProxyHostGroupFilter';
import type { ProxyHostGroups, ProxyHostListFilter } from '../../types/proxy-host';
import { Button, IconPlus, PageHeader, SearchInput, Select } from '../ui';

export type SortBy = 'name' | 'updated' | 'created';
export type SortOrder = 'asc' | 'desc';

interface ProxyHostFiltersProps {
  searchInput: string;
  onSearchChange: (value: string) => void;
  onClearSearch: () => void;
  sortBy: SortBy;
  sortOrder: SortOrder;
  onSortChange: (sortBy: SortBy, sortOrder: SortOrder) => void;
  onAdd: () => void;
  groups?: ProxyHostGroups;
  filter: ProxyHostListFilter;
  onFilterChange: (next: ProxyHostListFilter) => void;
  /** Total matching hosts, shown next to the title once known. */
  total?: number;
}

// Page title with search, sort and the one primary action, then the group
// filter row. Needs an @container ancestor (ProxyHostList's root).
export function ProxyHostFilters({
  searchInput,
  onSearchChange,
  onClearSearch,
  sortBy,
  sortOrder,
  onSortChange,
  onAdd,
  groups,
  filter,
  onFilterChange,
  total,
}: ProxyHostFiltersProps) {
  const { can } = usePermissions();
  const { t } = useTranslation(['proxyHost', 'common']);
  const canWrite = can('proxy:write');

  return (
    <>
      <PageHeader
        title={t('list.title')}
        count={total}
        actions={
          <>
            <SearchInput
              value={searchInput}
              onChange={(e) => onSearchChange(e.target.value)}
              onClear={onClearSearch}
              clearLabel={t('list.clearSearch')}
              aria-label={t('list.search')}
              placeholder={t('list.search')}
              className="w-full @xl:w-60"
            />
            <div className="flex w-full items-center gap-2 @xl:w-auto">
              <Select
                value={`${sortBy}-${sortOrder}`}
                aria-label={t('list.sort.label')}
                onChange={(e) => {
                  const [by, order] = e.target.value.split('-') as [SortBy, SortOrder];
                  onSortChange(by, order);
                }}
                className="min-w-0 flex-1 @xl:w-auto @xl:flex-none"
              >
                <option value="name-asc">{t('list.sort.nameAsc')}</option>
                <option value="name-desc">{t('list.sort.nameDesc')}</option>
                <option value="updated-desc">{t('list.sort.updatedDesc')}</option>
                <option value="updated-asc">{t('list.sort.updatedAsc')}</option>
                <option value="created-desc">{t('list.sort.createdDesc')}</option>
                <option value="created-asc">{t('list.sort.createdAsc')}</option>
              </Select>
              <ApplyAgain />
              <Button
                variant="primary"
                leadingIcon={<IconPlus />}
                onClick={onAdd}
                disabled={!canWrite}
                title={canWrite ? undefined : t('common:noPermission')}
              >
                {t('list.addNew')}
              </Button>
            </div>
          </>
        }
      />

      {/* Auto-group panel: tag chips + domain/upstream/status selects. */}
      <ProxyHostGroupFilter groups={groups} filter={filter} onChange={onFilterChange} />
    </>
  );
}
