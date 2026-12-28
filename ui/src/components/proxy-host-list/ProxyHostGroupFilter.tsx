import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { ProxyHostGroups, ProxyHostListFilter } from '../../types/proxy-host'
import { PROTECTION_FILTERS } from '../../types/protection'
import { protectionFilterText } from '../protection/protectionText'
import { Button, Chip, IconX, Select, cx } from '../ui'

interface ProxyHostGroupFilterProps {
  groups?: ProxyHostGroups
  filter: ProxyHostListFilter
  onChange: (next: ProxyHostListFilter) => void
}

// Tag cardinality is unbounded — one bucket per distinct label across every
// host — so the chips are capped the way the row chips are. Without a cap a
// few hundred tags push the list itself off the first screen.
const MAX_VISIBLE_GROUP_TAGS = 12

// The panel is drawn from GET /proxy-hosts/groups, so it only ever offers
// buckets that actually match something. Tag chips toggle (AND semantics, the
// same rule the API applies); the three selects are single-valued.
export function ProxyHostGroupFilter({ groups, filter, onChange }: ProxyHostGroupFilterProps) {
  const { t } = useTranslation(['proxyHost', 'protection'])
  const [showAllTags, setShowAllTags] = useState(false)
  const active = filter.tags ?? []
  const hasAny = active.length > 0 || !!filter.domain || !!filter.upstream || filter.enabled !== undefined || !!filter.protection
  if (!groups) return null
  const toggleTag = (tag: string) =>
    onChange({ ...filter, tags: active.includes(tag) ? active.filter((x) => x !== tag) : [...active, tag] })

  // A tag the operator is currently filtering by must stay on screen even when
  // it sorts past the cap — otherwise their own filter is invisible and there
  // is no chip left to unselect it with. The filter keeps the server's
  // count-desc order and visits each bucket once, so no de-duplication needed.
  const visibleTags = showAllTags
    ? groups.tags
    : groups.tags.filter((g, i) => i < MAX_VISIBLE_GROUP_TAGS || active.includes(g.name))
  const hiddenTagCount = groups.tags.length - visibleTags.length
  const canToggleTags = showAllTags ? groups.tags.length > MAX_VISIBLE_GROUP_TAGS : hiddenTagCount > 0

  // Narrow: each select takes an equal share of its line. Wider: a fixed width.
  const selectBox = 'min-w-36 flex-1 @xl:w-48 @xl:flex-none'

  return (
    // Tags on one line, the selects on the next: side by side, the selects got
    // squeezed into one narrow column whenever the tags filled the width.
    <div className="flex flex-col gap-3" data-testid="group-filter">
      {groups.tags.length > 0 && (
        <div className="flex min-w-0 flex-col items-start gap-1.5">
          {/* Expanded, the chips scroll inside their own box; the toggle sits
              outside it so "show less" never scrolls out of reach. */}
          <div className={cx('flex flex-wrap items-center gap-1.5', showAllTags && 'max-h-40 overflow-y-auto')}>
            <span className="me-1 text-caption text-fg-subtle">{t('list.groups.tags')}</span>
            {visibleTags.map((g) => (
              <Chip
                key={g.name}
                selected={active.includes(g.name)}
                count={g.count}
                onClick={() => toggleTag(g.name)}
                data-testid={`group-tag-${g.name}`}
                className="max-w-full"
              >
                <span className="truncate">{g.name}</span>
              </Chip>
            ))}
          </div>
          {canToggleTags && (
            <button
              type="button"
              onClick={() => setShowAllTags((prev) => !prev)}
              className="rounded-badge text-caption font-medium text-accent hover:underline"
              data-testid="group-tags-toggle"
            >
              {showAllTags ? t('list.groups.showLessTags') : t('list.groups.showAllTags', { n: hiddenTagCount })}
            </button>
          )}
        </div>
      )}
      <div className="flex min-w-0 flex-wrap items-center gap-2">
        <div className={selectBox}>
          <Select
            size="sm"
            value={filter.domain ?? ''}
            onChange={(e) => onChange({ ...filter, domain: e.target.value || undefined })}
            aria-label={t('list.groups.domain')}
            data-testid="group-domain"
          >
            <option value="">
              {t('list.groups.domain')}: {t('list.groups.any')}
            </option>
            {groups.domains.map((g) => (
              <option key={g.name} value={g.name}>
                {g.name} ({g.count})
              </option>
            ))}
          </Select>
        </div>
        <div className={selectBox}>
          <Select
            size="sm"
            value={filter.upstream ?? ''}
            onChange={(e) => onChange({ ...filter, upstream: e.target.value || undefined })}
            aria-label={t('list.groups.upstream')}
            data-testid="group-upstream"
          >
            <option value="">
              {t('list.groups.upstream')}: {t('list.groups.any')}
            </option>
            {groups.upstreams.map((g) => (
              <option key={g.name} value={g.name}>
                {g.name} ({g.count})
              </option>
            ))}
          </Select>
        </div>
        <div className={selectBox}>
          <Select
            size="sm"
            value={filter.enabled === undefined ? '' : String(filter.enabled)}
            onChange={(e) =>
              onChange({ ...filter, enabled: e.target.value === '' ? undefined : e.target.value === 'true' })
            }
            aria-label={t('list.groups.status')}
            data-testid="group-status"
          >
            <option value="">
              {t('list.groups.status')}: {t('list.groups.any')}
            </option>
            <option value="true">
              {t('list.filter.enabled')} ({groups.status.enabled})
            </option>
            <option value="false">
              {t('list.filter.disabled')} ({groups.status.disabled})
            </option>
          </Select>
        </div>
        <div className={selectBox}>
          <Select
            size="sm"
            value={filter.protection ?? ''}
            onChange={(e) => onChange({ ...filter, protection: e.target.value || undefined })}
            aria-label={t('protection:page.filter')}
            data-testid="group-protection"
          >
            <option value="">
              {t('protection:kind.attacks')}: {t('list.groups.any')}
            </option>
            {PROTECTION_FILTERS.map((f) => (
              <option key={f} value={f}>
                {protectionFilterText(t, f)}
              </option>
            ))}
          </Select>
        </div>
        {hasAny && (
          <Button
            variant="ghost"
            size="sm"
            leadingIcon={<IconX />}
            onClick={() => onChange({})}
            data-testid="group-clear"
          >
            {t('list.groups.clear')}
          </Button>
        )}
      </div>
    </div>
  )
}
