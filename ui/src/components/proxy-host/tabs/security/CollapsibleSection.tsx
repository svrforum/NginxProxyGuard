import { useId, useState, type ReactNode } from 'react'
import { IconChevronDown, cx } from '../../../ui'

interface CollapsibleSectionProps {
  title: string
  /** The setting's current value ("켜짐", "2개", "상속"), shown on the row while it is closed. */
  summary?: ReactNode
  defaultOpen?: boolean
  children: ReactNode
}

/**
 * A white Section whose heading row opens and closes it. Closed, the row
 * states the current value, so nobody has to open it to know.
 */
export function CollapsibleSection({ title, summary, defaultOpen = true, children }: CollapsibleSectionProps) {
  const [open, setOpen] = useState(defaultOpen)
  const titleId = useId()

  return (
    <section aria-labelledby={titleId} className="surface flex min-w-0 flex-col rounded-section bg-surface">
      <button
        type="button"
        onClick={() => setOpen((prev) => !prev)}
        aria-expanded={open}
        className="flex min-h-14 w-full items-center justify-between gap-3 rounded-section px-5 py-3 text-start transition-[background-color] duration-150 ease-out hover:bg-hover"
      >
        <span id={titleId} className="min-w-0 text-base leading-[1.35] font-bold tracking-[-0.01em] text-fg">
          {title}
        </span>
        <span className="inline-flex min-w-0 shrink items-center gap-2 text-sm text-fg-subtle">
          {!open && summary != null && (
            <span className="truncate" title={typeof summary === 'string' ? summary : undefined}>
              {summary}
            </span>
          )}
          <IconChevronDown
            size={18}
            className={cx('transition-[rotate] duration-150 ease-out motion-reduce:transition-none', open && 'rotate-180')}
          />
        </span>
      </button>
      {/* CSS hidden toggle keeps children mounted so any local state is preserved */}
      <div className={open ? 'flex flex-col gap-4 px-5 pb-5' : 'hidden'}>{children}</div>
    </section>
  )
}
