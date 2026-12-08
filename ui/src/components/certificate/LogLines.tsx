import { forwardRef, type ReactNode } from 'react'
import type { CertificateLog } from '../../types/certificate'
import { TIME, formatDateTime } from '../../utils/dateTime'
import { IconAlert, IconCheck, IconInfo, IconX, cx } from '../ui'

// An issuance or renewal log, read as a log: monospace lines in their own
// scrolling box, each with its time, step and a level icon whose shape (not
// only its colour) tells a failure from a warning from a success.

const levelTone: Record<CertificateLog['level'], string> = {
  success: 'text-success',
  error: 'text-danger',
  warn: 'text-warning',
  info: 'text-fg-subtle',
}

function LevelIcon({ level }: { level: CertificateLog['level'] }) {
  const props = { size: 14, strokeWidth: 2.25 }
  switch (level) {
    case 'success':
      return <IconCheck {...props} />
    case 'error':
      return <IconX {...props} />
    case 'warn':
      return <IconAlert {...props} />
    default:
      return <IconInfo {...props} />
  }
}

interface LogLinesProps {
  logs: CertificateLog[]
  /** Shown in the box when there are no lines yet (waiting spinner, "no logs"). */
  empty?: ReactNode
  /** Extra line at the end, e.g. "Processing…" while the job runs. */
  footer?: ReactNode
  className?: string
}

export const LogLines = forwardRef<HTMLDivElement, LogLinesProps>(function LogLines({ logs, empty, footer, className }, ref) {
  return (
    <div
      ref={ref}
      tabIndex={0}
      role="log"
      className={cx(
        'min-h-0 overflow-y-auto rounded-control bg-well p-3 font-mono text-[0.8125rem] leading-[1.5] text-fg',
        'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent',
        className,
      )}
    >
      {logs.length === 0 && empty}
      {logs.length > 0 && (
        <ol className="flex flex-col gap-1.5">
          {logs.map((log, index) => (
            <li key={index} className="flex items-start gap-2">
              <span className={cx('mt-[3px] shrink-0', levelTone[log.level] ?? levelTone.info)}>
                <LevelIcon level={log.level} />
              </span>
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-x-2 text-micro text-fg-subtle">
                  <span className="tabular-nums">{formatDateTime(log.timestamp, TIME)}</span>
                  {log.step && <span className="rounded-badge bg-chip px-1.5 text-fg-muted">{log.step}</span>}
                </div>
                <p
                  className={cx(
                    'whitespace-pre-wrap break-words',
                    log.level === 'error' && 'text-danger',
                    log.level === 'warn' && 'text-warning',
                  )}
                >
                  {log.message}
                </p>
              </div>
            </li>
          ))}
        </ol>
      )}
      {footer}
    </div>
  )
})
