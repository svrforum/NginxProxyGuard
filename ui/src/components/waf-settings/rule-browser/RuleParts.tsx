import { useId, useState, type ReactNode } from 'react'
import { Badge, IconChevronDown, cx } from '../../ui'

/** A rule id: neutral, monospaced, so a column of ids scans. */
export function RuleIdBadge({ children }: { children: ReactNode }) {
  return <Badge className="shrink-0 font-mono">{children}</Badge>
}

/** CRS / exploit severity. Only the two that call for attention carry a tone. */
export function SeverityBadge({ severity }: { severity: string }) {
  const s = severity.toUpperCase()
  const tone = s === 'CRITICAL' ? 'danger' : s === 'ERROR' || s === 'HIGH' ? 'warning' : 'neutral'
  return <Badge tone={tone} className="shrink-0">{severity}</Badge>
}

interface CategoryHeaderProps {
  name: string
  /** Second line: description and counts. */
  meta: ReactNode
  expanded: boolean
  onToggle: () => void
  /** Bulk actions on the right. */
  actions?: ReactNode
}

/** The sticky heading of one category in the "all" view; it folds the category. */
export function CategoryHeader({ name, meta, expanded, onToggle, actions }: CategoryHeaderProps) {
  return (
    <div className="surface sticky top-0 z-10 flex flex-wrap items-center justify-between gap-x-3 gap-y-2 border-b border-subtle bg-surface px-4 py-2.5">
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={expanded}
        className="flex min-w-0 flex-1 items-center gap-2 rounded-control-sm text-start"
      >
        <IconChevronDown
          size={16}
          className={cx(
            'shrink-0 text-fg-subtle transition-[rotate] duration-150 ease-out motion-reduce:transition-none',
            !expanded && '-rotate-90',
          )}
        />
        <span className="min-w-0">
          <span className="block font-semibold text-fg">{name}</span>
          <span className="block text-caption text-fg-subtle">{meta}</span>
        </span>
      </button>
      {actions && <div className="flex shrink-0 items-center gap-1.5">{actions}</div>}
    </div>
  )
}

interface RuleRowProps {
  /** Rule id badge, name or description, and small badges, in one line. */
  summary: ReactNode
  /** Switch or state on the right. */
  control: ReactNode
  /** Shown under the row when opened; the row opens only when there is some. */
  details?: ReactNode
  /** Switched off here or globally: the row is muted. */
  muted?: boolean
}

/** One rule: a dense row whose left part opens its details. */
export function RuleRow({ summary, control, details, muted }: RuleRowProps) {
  const [open, setOpen] = useState(false)
  const detailsId = useId()
  const body = <span className={cx('flex min-w-0 flex-1 items-center gap-2.5', muted && 'opacity-60')}>{summary}</span>

  return (
    <li className="border-b border-subtle last:border-b-0">
      <div className="flex min-h-12 items-center justify-between gap-3 px-4 py-1.5">
        {details ? (
          <button
            type="button"
            onClick={() => setOpen((v) => !v)}
            aria-expanded={open}
            aria-controls={detailsId}
            className="-mx-1.5 flex min-w-0 flex-1 items-center gap-2 rounded-control-sm px-1.5 py-1.5 text-start transition-[background-color] duration-150 ease-out hover:bg-hover"
          >
            {body}
            <IconChevronDown
              size={16}
              className={cx(
                'shrink-0 text-fg-subtle transition-[rotate] duration-150 ease-out motion-reduce:transition-none',
                open && 'rotate-180',
              )}
            />
          </button>
        ) : (
          <div className="flex min-w-0 flex-1 items-center py-1.5">{body}</div>
        )}
        <div className="flex shrink-0 items-center gap-2">{control}</div>
      </div>
      {details && open && (
        <div id={detailsId} className="flex flex-col gap-2 px-4 pb-3 ps-10">
          {details}
        </div>
      )}
    </li>
  )
}

/** The rule's text in the row: truncates, the full text stays in `title`. */
export function RuleText({ text, fallback }: { text?: string; fallback: string }) {
  return (
    <span className="min-w-0 truncate text-sm text-fg" title={text || undefined}>
      {text || <span className="text-fg-subtle">{fallback}</span>}
    </span>
  )
}

interface DetailPanelProps {
  title: ReactNode
  /** Label/value pairs; empty values are left out. */
  items: Array<{ label: ReactNode; value?: ReactNode }>
  children?: ReactNode
}

/** Who switched a rule off, when and why: a quiet well under the row. */
export function DetailPanel({ title, items, children }: DetailPanelProps) {
  return (
    <div className="rounded-control bg-well px-3.5 py-3 text-sm">
      <p className="mb-2 font-semibold text-fg">{title}</p>
      {items.some((i) => i.value) && (
        <dl className="grid gap-x-6 gap-y-2 sm:grid-cols-2">
          {items
            .filter((i) => i.value)
            .map((i, n) => (
              <div key={n} className="min-w-0">
                <dt className="text-caption text-fg-subtle">{i.label}</dt>
                <dd className="font-medium break-words text-fg">{i.value}</dd>
              </div>
            ))}
        </dl>
      )}
      {children}
    </div>
  )
}

/** Centered message in the rule pane (loading, error, empty). */
export function PaneMessage({ children }: { children: ReactNode }) {
  return <div className="flex min-h-40 flex-col items-center justify-center gap-3 p-6 text-center text-sm text-fg-subtle">{children}</div>
}
