import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { cx, IconAlert, IconCheckCircle, IconInfo, Spinner } from '../ui'

export interface StatusLineProps {
  tone: 'success' | 'busy' | 'warning' | 'danger' | 'info'
  title: ReactNode
  detail?: ReactNode
  /** Text of another program, folded under "Details". */
  raw?: string
  /** What went wrong with one of the actions. */
  error?: string
  actions?: ReactNode
}

const colours = { success: 'text-success', busy: 'text-accent', warning: 'text-warning', danger: 'text-danger', info: 'text-fg-subtle' } as const

/** One thing and how it stands: an icon, a sentence, what follows from it, and what can be done. */
export function StatusLine({ tone, title, detail, raw, error, actions }: StatusLineProps) {
  const { t } = useTranslation('proxyHost')
  const Icon = tone === 'success' ? IconCheckCircle : tone === 'info' ? IconInfo : IconAlert
  return (
    <div role="status" className="flex min-w-0 gap-3">
      <span aria-hidden="true" className={cx('mt-0.5 inline-flex shrink-0', colours[tone])}>
        {tone === 'busy' ? <Spinner size={18} /> : <Icon size={18} />}
      </span>
      <div className="flex min-w-0 flex-1 flex-col gap-1">
        <p className="font-medium text-fg">{title}</p>
        {detail && <p className="text-caption break-words text-fg-muted">{detail}</p>}
        {raw && (
          <details className="text-caption text-fg-subtle">
            <summary className="cursor-pointer select-none">{t('https.details')}</summary>
            <p className="mt-1 max-h-32 overflow-auto rounded-control-sm bg-well p-2.5 font-mono text-micro leading-normal font-normal break-words whitespace-pre-wrap text-fg-muted">{raw}</p>
          </details>
        )}
        {error && <p role="alert" className="text-caption text-danger">{error}</p>}
        {actions && <div className="mt-1.5 flex flex-wrap gap-2 empty:hidden">{actions}</div>}
      </div>
    </div>
  )
}
