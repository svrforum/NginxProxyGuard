import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Checkbox, SearchInput, cx } from '../../ui'

export interface RuleCategoryNavItem {
  id: string
  name: string
  ruleCount: number
  /** Rules switched off in this category (shown as a count when > 0). */
  disabledCount: number
}

interface RuleBrowserProps {
  search: string
  onSearch: (value: string) => void
  searchPlaceholder: string
  disabledOnly: boolean
  onDisabledOnly: (value: boolean) => void
  disabledOnlyLabel: ReactNode
  /** "N개 표시 (M개 비활성)". */
  countText: ReactNode
  allLabel: string
  categories: RuleCategoryNavItem[]
  activeCategory: string
  onCategory: (id: string) => void
  ruleCountLabel: (count: number) => string
  /** `page`: a fixed-height pane in a card. `fill`: fills a dialog body. */
  height?: 'page' | 'fill'
  /** The rule list (loading, error, empty or the categories). */
  children: ReactNode
}

/**
 * The rule browser of the WAF and exploit-rule screens: search and filter on
 * top, the categories on the left (a scrolling row of chips below md), the
 * rules on the right. Both panes scroll on their own.
 */
export function RuleBrowser({
  search,
  onSearch,
  searchPlaceholder,
  disabledOnly,
  onDisabledOnly,
  disabledOnlyLabel,
  countText,
  allLabel,
  categories,
  activeCategory,
  onCategory,
  ruleCountLabel,
  height = 'page',
  children,
}: RuleBrowserProps) {
  const { t } = useTranslation('common')

  const navItem = (id: string, name: string, sub?: string, count?: number) => {
    const selected = activeCategory === id
    return (
      <li key={id} className="shrink-0">
        <button
          type="button"
          onClick={() => onCategory(id)}
          aria-current={selected ? 'true' : undefined}
          className={cx(
            'flex w-full flex-col items-start gap-0.5 rounded-control px-3 py-2 text-start text-sm whitespace-nowrap transition-[background-color] duration-150 ease-out',
            selected ? 'bg-chip font-semibold text-fg' : 'text-fg-muted hover:bg-hover',
          )}
        >
          <span className="flex w-full items-center justify-between gap-2">
            <span className="truncate" title={name}>{name}</span>
            {count != null && count > 0 && (
              <span className="rounded-badge bg-well px-1.5 text-micro font-semibold text-fg-muted tabular-nums">{count}</span>
            )}
          </span>
          {sub && <span className="text-caption font-normal text-fg-subtle">{sub}</span>}
        </button>
      </li>
    )
  }

  return (
    <div className={cx('flex min-h-0 flex-col', height === 'fill' && 'flex-1')}>
      {/* Toolbar */}
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-subtle px-5 py-3">
        <SearchInput
          size="sm"
          className="min-w-[200px] flex-1"
          aria-label={searchPlaceholder}
          placeholder={searchPlaceholder}
          value={search}
          onChange={(e) => onSearch(e.target.value)}
          onClear={() => onSearch('')}
          clearLabel={t('buttons.clear')}
        />
        <Checkbox
          label={disabledOnlyLabel}
          checked={disabledOnly}
          onChange={(e) => onDisabledOnly(e.target.checked)}
        />
        <p className="text-sm text-fg-subtle tabular-nums">{countText}</p>
      </div>

      <div
        className={cx(
          'flex min-h-0 flex-col md:flex-row',
          height === 'page' ? 'md:h-[600px]' : 'flex-1',
        )}
      >
        {/* Categories */}
        <nav
          aria-label={allLabel}
          className="shrink-0 overflow-x-auto border-b border-subtle [scrollbar-width:thin] md:w-56 md:overflow-x-visible md:overflow-y-auto md:border-e md:border-b-0"
        >
          <ul className="flex gap-1 p-2 md:flex-col">
            {navItem('all', allLabel)}
            {categories.map((cat) => navItem(cat.id, cat.name, ruleCountLabel(cat.ruleCount), cat.disabledCount))}
          </ul>
        </nav>

        {/* Rules */}
        <div className={cx('min-w-0 flex-1 overflow-y-auto', height === 'page' && 'max-md:max-h-[600px]')}>{children}</div>
      </div>
    </div>
  )
}
