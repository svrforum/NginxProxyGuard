import { useLayoutEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { cx } from '../ui'

// Long text (an ACME problem document, a multi-line error) clamped to three
// lines, with "more" only when the clamp actually hides something. Wraps
// anywhere and keeps the line breaks it came with.
export function ClampedText({ text, className }: { text: string; className?: string }) {
  const { t } = useTranslation(['certificates', 'common'])
  const [expanded, setExpanded] = useState(false)
  const [clipped, setClipped] = useState(false)
  const ref = useRef<HTMLParagraphElement>(null)

  useLayoutEffect(() => {
    const el = ref.current
    if (!el || expanded) return
    const measure = () => setClipped(el.scrollHeight > el.clientHeight + 1)
    measure()
    const observer = new ResizeObserver(measure)
    observer.observe(el)
    return () => observer.disconnect()
  }, [text, expanded])

  return (
    <div className={className}>
      <p ref={ref} className={cx('whitespace-pre-wrap break-words', !expanded && 'line-clamp-3')}>
        {text}
      </p>
      {(clipped || expanded) && (
        <button
          type="button"
          onClick={() => setExpanded((v) => !v)}
          aria-expanded={expanded}
          className="mt-1 rounded-badge text-caption font-semibold underline underline-offset-2"
        >
          {expanded ? t('certificates:list.collapse') : t('common:buttons.loadMore')}
        </button>
      )}
    </div>
  )
}
