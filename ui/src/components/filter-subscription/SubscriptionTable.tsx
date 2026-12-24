import { useTranslation } from 'react-i18next';
import type { FilterSubscription } from '../../types/filter-subscription';
import { Badge, Button, DataTable } from '../ui';

/** What a list holds (IP, CIDR, user agent): a label, so it stays neutral. */
export function TypeBadge({ type }: { type: string }) {
  return <Badge>{type === 'user_agent' ? 'User-Agent' : type.toUpperCase()}</Badge>;
}

/** The last fetch: ok, failed, or never run. Only this gets a tone. */
export function StatusBadge({ sub }: { sub: FilterSubscription }) {
  const { t } = useTranslation('filterSubscription');
  if (!sub.last_fetched_at) return <Badge>{t('list.status.never')}</Badge>;
  if (sub.last_error) return <Badge tone="danger" title={sub.last_error}>{t('list.status.error')}</Badge>;
  return <Badge tone="success">{t('list.status.ok')}</Badge>;
}

const SHOWN_ENTRIES = 500;

export function EntriesPanel({
  entries, isLoading, searchQuery, entryExclusions, onToggleExclusion, isTogglingExclusion,
}: {
  entries: { value: string; reason?: string }[];
  isLoading?: boolean;
  searchQuery?: string;
  entryExclusions?: Set<string>;
  onToggleExclusion?: (value: string) => void;
  isTogglingExclusion?: boolean;
}) {
  const { t } = useTranslation('filterSubscription');
  if (isLoading) return <p className="py-2 text-caption text-fg-subtle">{t('common:status.loading')}</p>;
  if (!entries.length) return <p className="py-2 text-caption text-fg-subtle">{t('list.noEntries')}</p>;

  const filtered = searchQuery
    ? entries.filter(e => e.value.includes(searchQuery) || (e.reason && e.reason.toLowerCase().includes(searchQuery.toLowerCase())))
    : entries;

  return (
    <div className="flex flex-col gap-1.5">
      {searchQuery && (
        <p role="status" className="text-caption text-fg-subtle tabular-nums">
          {t('list.found', { count: filtered.length, total: entries.length })}
        </p>
      )}
      <div className="max-h-72 overflow-y-auto rounded-control bg-well px-1">
        {/* @container: in a narrow panel the reason moves under the entry. */}
        <DataTable dense wrapperClassName="@container">
          <tbody>
            {filtered.slice(0, SHOWN_ENTRIES).map((entry, i) => {
              const isExcluded = entryExclusions?.has(entry.value) ?? false;
              return (
                <tr key={i} className={isExcluded ? 'text-fg-subtle' : undefined}>
                  <td className="w-full max-w-0 @lg:w-auto @lg:max-w-none @lg:whitespace-nowrap">
                    <span
                      className={`block truncate font-mono ${isExcluded ? 'line-through' : ''}`}
                      title={entry.value}
                    >
                      {entry.value}
                    </span>
                    <span className="block truncate text-caption text-fg-muted @lg:hidden" title={entry.reason}>
                      {entry.reason || '-'}
                    </span>
                  </td>
                  <td className="hidden w-full text-fg-muted @lg:table-cell">{entry.reason || '-'}</td>
                  {onToggleExclusion && (
                    <td className="text-end">
                      <Button
                        size="sm"
                        variant={isExcluded ? 'secondary' : 'ghost'}
                        onClick={() => onToggleExclusion(entry.value)}
                        disabled={isTogglingExclusion}
                      >
                        {isExcluded ? t('entryExclusions.include') : t('entryExclusions.exclude')}
                      </Button>
                    </td>
                  )}
                </tr>
              );
            })}
          </tbody>
        </DataTable>
        {filtered.length > SHOWN_ENTRIES && (
          <p className="px-3 py-2 text-center text-caption text-fg-subtle">
            {t('list.moreEntries', { count: filtered.length - SHOWN_ENTRIES })}
          </p>
        )}
      </div>
    </div>
  );
}
