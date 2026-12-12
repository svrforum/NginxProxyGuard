import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import { Pagination, Select } from '../ui';

const PER_PAGE_OPTIONS = [10, 20, 50, 100];

interface CertificatePaginationProps {
  currentPage: number;
  totalPages: number;
  total: number;
  perPage: number;
  onPageChange: (page: number) => void;
  /** Omit to hide the page-size select. */
  onPerPageChange?: (perPage: number) => void;
}

// List footer shared by the certificate screens: "1-20 of 57" and the page
// size on the left, the pages on the right (first and last stay one click away).
export default function CertificatePagination({
  currentPage,
  totalPages,
  total,
  perPage,
  onPageChange,
  onPerPageChange,
}: CertificatePaginationProps) {
  const { t } = useTranslation(['certificates', 'common']);
  const perPageId = useId();

  if (total <= 0) return null;

  return (
    <Pagination
      page={currentPage}
      totalPages={totalPages}
      onPageChange={onPageChange}
      labels={{
        nav: t('common:pagination.page'),
        previous: t('list.pagination.previous'),
        next: t('list.pagination.next'),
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
          {onPerPageChange && (
            <span className="inline-block w-[6.5rem]">
              <label htmlFor={perPageId} className="sr-only">
                {t('common:pagination.itemsPerPage')}
              </label>
              <Select id={perPageId} size="sm" value={perPage} onChange={(e) => onPerPageChange(Number(e.target.value))}>
                {PER_PAGE_OPTIONS.map((option) => (
                  <option key={option} value={option}>
                    {t('list.perPage', { count: option })}
                  </option>
                ))}
              </Select>
            </span>
          )}
        </span>
      }
    />
  );
}
