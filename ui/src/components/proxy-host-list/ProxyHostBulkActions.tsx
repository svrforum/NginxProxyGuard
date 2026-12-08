import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import { Pagination, Select } from '../ui';

const PER_PAGE_OPTIONS = [10, 20, 50] as const;

interface ProxyHostBulkActionsProps {
  currentPage: number;
  totalPages: number;
  total: number;
  perPage: number;
  onPageChange: (page: number) => void;
  onPerPageChange: (perPage: number) => void;
}

// List footer: "1-20 / 57" and the page size on the left, pages on the right.
// The first and last page stay one click away as numbered buttons.
export function ProxyHostBulkActions({
  currentPage,
  totalPages,
  total,
  perPage,
  onPageChange,
  onPerPageChange,
}: ProxyHostBulkActionsProps) {
  const { t } = useTranslation(['proxyHost', 'common']);
  const perPageId = useId();

  if (total === 0) return null;

  return (
    <Pagination
      page={currentPage}
      totalPages={totalPages}
      onPageChange={onPageChange}
      labels={{
        nav: t('common:pagination.page'),
        previous: t('common:buttons.previous'),
        next: t('common:buttons.next'),
      }}
      summary={
        <span className="inline-flex flex-wrap items-center gap-x-4 gap-y-2">
          <span>
            {t('list.showing', {
              from: (currentPage - 1) * perPage + 1,
              to: Math.min(currentPage * perPage, total),
              total,
            })}
          </span>
          <span className="inline-flex items-center gap-2">
            <label htmlFor={perPageId}>{t('list.perPage')}</label>
            <span className="inline-block w-[4.5rem]">
              <Select id={perPageId} size="sm" value={perPage} onChange={(e) => onPerPageChange(Number(e.target.value))}>
                {PER_PAGE_OPTIONS.map((option) => (
                  <option key={option} value={option}>
                    {option}
                  </option>
                ))}
              </Select>
            </span>
          </span>
        </span>
      }
    />
  );
}
