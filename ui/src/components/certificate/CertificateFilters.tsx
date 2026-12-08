import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Button, SearchInput, Select } from '../ui';

type SortOption = 'created-desc' | 'created-asc' | 'expires-asc' | 'expires-desc' | 'domain-asc' | 'domain-desc';

interface CertificateFiltersProps {
  searchInput: string;
  setSearchInput: (value: string) => void;
  onClearSearch: () => void;
  statusFilter: string;
  setStatusFilter: (value: string) => void;
  providerFilter: string;
  setProviderFilter: (value: string) => void;
  sortOption: SortOption;
  onSortChange: (value: SortOption) => void;
  onPageReset: () => void;
  /** A list-wide action that sits at the end of the row (bulk delete). */
  action?: ReactNode;
}

// Search first, then the filters and the sort. Every select has a name, and
// one button clears whatever narrows the list. Needs an @container ancestor.
export default function CertificateFilters({
  searchInput,
  setSearchInput,
  onClearSearch,
  statusFilter,
  setStatusFilter,
  providerFilter,
  setProviderFilter,
  sortOption,
  onSortChange,
  onPageReset,
  action,
}: CertificateFiltersProps) {
  const { t } = useTranslation(['certificates', 'common']);
  const filtered = searchInput !== '' || statusFilter !== '' || providerFilter !== '';

  const clearAll = () => {
    setStatusFilter('');
    setProviderFilter('');
    onClearSearch();
  };

  return (
    <div className="flex flex-wrap items-center gap-2">
      <SearchInput
        value={searchInput}
        onChange={(e) => setSearchInput(e.target.value)}
        onClear={onClearSearch}
        clearLabel={t('list.searchClear')}
        aria-label={t('list.search')}
        placeholder={t('list.search')}
        className="w-full @2xl:w-auto @2xl:min-w-60 @2xl:flex-1"
      />
      <div className="grid w-full grid-cols-2 gap-2 @2xl:flex @2xl:w-auto">
        <Select
          aria-label={t('list.status')}
          value={statusFilter}
          onChange={(e) => { setStatusFilter(e.target.value); onPageReset(); }}
          className="@2xl:w-auto"
        >
          <option value="">{t('list.filter.allStatus')}</option>
          <option value="issued">{t('certStatuses.issued')}</option>
          <option value="pending">{t('certStatuses.pending')}</option>
          <option value="expired">{t('certStatuses.expired')}</option>
          <option value="error">{t('certStatuses.error')}</option>
          <option value="renewing">{t('certStatuses.renewing')}</option>
        </Select>
        <Select
          aria-label={t('list.provider')}
          value={providerFilter}
          onChange={(e) => { setProviderFilter(e.target.value); onPageReset(); }}
          className="@2xl:w-auto"
        >
          <option value="">{t('list.filter.allProvider')}</option>
          <option value="letsencrypt">{t('certProviders.letsencrypt')}</option>
          <option value="selfsigned">{t('certProviders.selfsigned')}</option>
          <option value="custom">{t('certProviders.custom')}</option>
        </Select>
        <Select
          aria-label={t('list.sort.label')}
          value={sortOption}
          onChange={(e) => onSortChange(e.target.value as SortOption)}
          className="col-span-2 @2xl:w-auto"
        >
          <option value="created-desc">{t('list.sort.createdDesc')}</option>
          <option value="created-asc">{t('list.sort.createdAsc')}</option>
          <option value="expires-asc">{t('list.sort.expiresAsc')}</option>
          <option value="expires-desc">{t('list.sort.expiresDesc')}</option>
          <option value="domain-asc">{t('list.sort.domainAsc')}</option>
          <option value="domain-desc">{t('list.sort.domainDesc')}</option>
        </Select>
      </div>
      {filtered && (
        <Button variant="ghost" onClick={clearAll}>
          {t('common:buttons.reset')}
        </Button>
      )}
      {action && <div className="@2xl:ms-auto">{action}</div>}
    </div>
  );
}
