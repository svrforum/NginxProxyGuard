import { useEffect, useId, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { useNavigate } from 'react-router-dom'
import type { NavDialog } from '../../navigation'
import type { ProxyHost } from '../../types/proxy-host'
import { usePermissions } from '../../hooks/usePermissions'
import { addressFromSupportCode } from '../../utils/supportCode'
import { ModalShell } from '../common/ModalShell'
import { formatHostPort } from '../common/hostPort'
import { ALL_PROXY_HOSTS_KEY, fetchAllProxyHosts } from '../waf-settings/allProxyHosts'
import { IconBan, IconChevronRight, IconSearch, IconServer, cx } from '../ui'
import { bestMatches, matchScore, quickPages } from './quickSearchItems'

interface QuickSearchProps {
  isOpen: boolean
  onClose: () => void
  onOpenHost: (host: ProxyHost) => void
  onOpenDialog: (dialog: NavDialog) => void
}

interface Item {
  id: string
  icon: ReactNode
  label: string
  detail?: string
  run: () => void
}

/** The address a query stands for: typed as it is, or as the block page's support code. */
function queriedAddress(query: string): string | null {
  const text = query.trim()
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(text) && text.split('.').every((n) => Number(n) <= 255)) return text
  if (/^[0-9a-f:]+$/i.test(text) && text.split(':').length > 2) return text
  return addressFromSupportCode(text)
}

/** Go to a page, a host or a blocked address by typing (Ctrl+K / ⌘K). */
export function QuickSearch({ isOpen, onClose, ...actions }: QuickSearchProps) {
  const { t } = useTranslation('navigation')
  return (
    <ModalShell isOpen={isOpen} onClose={onClose} ariaLabel={t('quickSearch.title')} panelClassName="max-w-xl self-start mt-[12dvh]" bodyScroll>
      <SearchPanel onClose={onClose} {...actions} />
    </ModalShell>
  )
}

function SearchPanel({ onClose, onOpenHost, onOpenDialog }: Omit<QuickSearchProps, 'isOpen'>) {
  const { t } = useTranslation('navigation')
  const listId = useId()
  const navigate = useNavigate()
  const perms = usePermissions()
  const [query, setQuery] = useState('')
  const [active, setActive] = useState(0)
  const inputRef = useRef<HTMLInputElement>(null)

  // A frame later than the dialog, which notes where the focus was to give it back.
  useEffect(() => {
    const id = requestAnimationFrame(() => inputRef.current?.focus())
    return () => cancelAnimationFrame(id)
  }, [])

  const canReadHosts = !perms.isLoading && perms.can('proxy:read')
  const { data: hosts } = useQuery({
    queryKey: ALL_PROXY_HOSTS_KEY,
    queryFn: fetchAllProxyHosts,
    enabled: canReadHosts,
    staleTime: 30_000,
  })
  const pages = useMemo(() => quickPages(perms, (key) => t(key)), [perms, t])

  const go = (action: () => void) => () => {
    onClose()
    action()
  }
  const pageItem = (page: (typeof pages)[number]): Item => ({
    id: page.id,
    icon: <IconChevronRight size={16} />,
    label: page.label,
    detail: page.section,
    run: go(() => (page.dialog ? onOpenDialog(page.dialog) : page.route && navigate(page.route))),
  })

  const address = perms.can('waf:read') ? queriedAddress(query) : null
  const groups: { key: string; label: string; items: Item[] }[] = query.trim()
    ? [
        {
          key: 'address',
          label: t('quickSearch.address'),
          items: address
            ? [{ id: 'address', icon: <IconBan size={16} />, label: t('quickSearch.whyBlocked', { ip: address }), run: go(() => navigate(`/waf/block-check?ip=${encodeURIComponent(address)}`)) }]
            : [],
        },
        {
          key: 'hosts',
          label: t('quickSearch.hosts'),
          items: bestMatches(hosts ?? [], (h) => Math.max(...h.domain_names.map((d) => matchScore(query, d, h.forward_host, String(h.forward_port), (h.tags ?? []).join(' ')))), 6).map((h) => ({
            id: `host-${h.id}`,
            icon: <IconServer size={16} />,
            label: h.domain_names.find((d) => matchScore(query, d) > 0) ?? h.domain_names[0],
            detail: `${formatHostPort(h.forward_host, h.forward_port)}${h.enabled ? '' : ` · ${t('quickSearch.off')}`}`,
            run: go(() => onOpenHost(h)),
          })),
        },
        {
          key: 'pages',
          label: t('quickSearch.pages'),
          items: bestMatches(pages, (p) => matchScore(query, p.label, p.section, p.keywords), 8).map(pageItem),
        },
      ].filter((g) => g.items.length > 0)
    : [{ key: 'pages', label: t('quickSearch.pages'), items: pages.map(pageItem) }]

  const items = groups.flatMap((g) => g.items)
  const current = Math.min(active, Math.max(items.length - 1, 0))
  const optionId = (index: number) => `${listId}-${index}`

  const move = (to: number) => {
    if (items.length === 0) return
    const next = (to + items.length) % items.length
    setActive(next)
    document.getElementById(optionId(next))?.scrollIntoView({ block: 'nearest' })
  }

  const onKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    // Enter that only ends the composition of a Korean syllable is not a choice.
    if (e.nativeEvent.isComposing) return
    if (e.key === 'ArrowDown') move(current + 1)
    else if (e.key === 'ArrowUp') move(current - 1)
    else if (e.key === 'Enter') items[current]?.run()
    else return
    e.preventDefault()
  }

  let index = -1
  return (
    <>
      <div className="flex shrink-0 items-center gap-3 border-b border-subtle px-4">
        <IconSearch size={18} className="shrink-0 text-fg-subtle" aria-hidden="true" />
        <input
          ref={inputRef}
          type="text"
          role="combobox"
          aria-expanded={items.length > 0}
          aria-controls={listId}
          aria-activedescendant={items.length > 0 ? optionId(current) : undefined}
          aria-label={t('quickSearch.title')}
          placeholder={t('quickSearch.placeholder')}
          autoComplete="off"
          spellCheck={false}
          value={query}
          onChange={(e) => {
            setQuery(e.target.value)
            setActive(0)
          }}
          onKeyDown={onKeyDown}
          className="h-14 min-w-0 flex-1 bg-transparent text-base text-fg outline-none placeholder:text-fg-subtle"
        />
      </div>
      <div id={listId} role="listbox" aria-label={t('quickSearch.title')} className="max-h-[min(26rem,60dvh)] min-h-0 flex-1 overflow-y-auto overscroll-contain p-2">
        {items.length === 0 && <p role="presentation" className="px-3 py-8 text-center text-sm text-fg-muted">{t('quickSearch.empty')}</p>}
        {groups.map((group) => (
          <div key={group.key} role="group" aria-label={group.label} className="mb-1 last:mb-0">
            <p aria-hidden="true" className="px-3 pt-2 pb-1 text-caption font-semibold text-fg-subtle">{group.label}</p>
            {group.items.map((item) => {
              index += 1
              const i = index
              return (
                <div
                  key={item.id}
                  id={optionId(i)}
                  role="option"
                  aria-selected={i === current}
                  // The input keeps the focus, so the arrows go on working after a click that misses.
                  onMouseDown={(e) => e.preventDefault()}
                  onMouseMove={() => i !== current && setActive(i)}
                  onClick={item.run}
                  className={cx('flex min-h-11 cursor-pointer items-center gap-3 rounded-control px-3 py-2', i === current && 'bg-hover')}
                >
                  <span aria-hidden="true" className="shrink-0 text-fg-subtle">{item.icon}</span>
                  <span className="min-w-0 flex-1 truncate text-sm font-medium text-fg">{item.label}</span>
                  {item.detail && <span className="max-w-[45%] shrink-0 truncate text-caption text-fg-subtle">{item.detail}</span>}
                </div>
              )
            })}
          </div>
        ))}
      </div>
    </>
  )
}
