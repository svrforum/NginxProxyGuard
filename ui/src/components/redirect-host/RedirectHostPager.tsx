import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import { Pagination, Select } from '../ui';

const PER_PAGE_OPTIONS = [10, 20, 50, 100];

interface RedirectHostPagerProps {
  page: number;
  perPage: number;
  total: number;
  onPageChange: (page: number) => void;
  onPerPageChange: (perPage: number) => void;
}

/** List footer: "1-20 / 57" and the page size on the left, pages on the right. */
export function RedirectHostPager({ page, perPage, total, onPageChange, onPerPageChange }: RedirectHostPagerProps) {
  const { t } = useTranslation('common');
  const perPageId = useId();
  if (total === 0) return null;
  // A page size typed into the URL stays selectable next to the usual ones.
  const options = PER_PAGE_OPTIONS.includes(perPage)
    ? PER_PAGE_OPTIONS
    : [...PER_PAGE_OPTIONS, perPage].sort((a, b) => a - b);

  return (
    <Pagination
      page={page}
      totalPages={Math.ceil(total / perPage)}
      onPageChange={onPageChange}
      labels={{ nav: t('pagination.page'), previous: t('buttons.previous'), next: t('buttons.next') }}
      summary={
        <span className="inline-flex flex-wrap items-center gap-x-4 gap-y-2">
          <span>
            {t('pagination.showing', {
              from: (page - 1) * perPage + 1,
              to: Math.min(page * perPage, total),
              total,
            })}
          </span>
          <span className="inline-flex items-center gap-2">
            <label htmlFor={perPageId}>{t('pagination.itemsPerPage')}</label>
            <span className="inline-block w-[4.5rem]">
              <Select id={perPageId} size="sm" value={perPage} onChange={(e) => onPerPageChange(Number(e.target.value))}>
                {options.map((option) => (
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
