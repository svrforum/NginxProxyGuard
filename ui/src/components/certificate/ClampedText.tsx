import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { cx } from '../ui'

// Long text (an ACME problem document, a multi-line error) clamped to three
// lines with a toggle. Wraps anywhere, keeps the line breaks it came with.
const LONG = 180

export function ClampedText({ text, className }: { text: string; className?: string }) {
  const { t } = useTranslation(['certificates', 'common'])
  const [expanded, setExpanded] = useState(false)
  const long = text.length > LONG || text.split('\n').length > 3

  return (
    <div className={className}>
      <p className={cx('whitespace-pre-wrap break-words', long && !expanded && 'line-clamp-3')}>{text}</p>
      {long && (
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
