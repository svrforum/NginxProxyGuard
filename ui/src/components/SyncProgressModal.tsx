import { useId, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import ModalShell from './common/ModalShell'
import {
  Button,
  cx,
  IconCheck,
  IconChevronRight,
  IconX,
  ModalBody,
  ModalFooter,
  ModalHeader,
  Notice,
  Spinner,
} from './ui'

export interface SyncHostResult {
  host_id: string
  domain_names: string[]
  success: boolean
  error?: string
}

export interface SyncAllResult {
  total_hosts: number
  success_count: number
  failed_count: number
  hosts: SyncHostResult[]
  test_success: boolean
  test_error?: string
  reload_success: boolean
  reload_error?: string
}

interface SyncProgressModalProps {
  isOpen: boolean
  isLoading: boolean
  result: SyncAllResult | null
  onClose: () => void
}

const noop = () => {}

export function SyncProgressModal({ isOpen, isLoading, result, onClose }: SyncProgressModalProps) {
  const { t } = useTranslation(['common', 'proxyHost'])
  const [expandedErrors, setExpandedErrors] = useState<Set<string>>(new Set())
  const titleId = useId()

  const toggleError = (hostId: string) => {
    setExpandedErrors(prev => {
      const newSet = new Set(prev)
      if (newSet.has(hostId)) {
        newSet.delete(hostId)
      } else {
        newSet.add(hostId)
      }
      return newSet
    })
  }

  const hasErrors = result && (result.failed_count > 0 || !result.test_success || !result.reload_success)
  const isSuccess = result && !hasErrors

  return (
    // While the sync runs there is nothing to cancel: Esc and the backdrop do nothing.
    <ModalShell
      isOpen={isOpen}
      onClose={isLoading ? noop : onClose}
      closeOnBackdrop={!isLoading}
      labelledById={titleId}
      panelClassName="max-w-2xl"
      bodyScroll
    >
      {isLoading ? (
        <ModalHeader title={t('common:actions.syncAll')} titleId={titleId} />
      ) : (
        <ModalHeader title={t('common:actions.syncAll')} titleId={titleId} onClose={onClose} closeLabel={t('common:buttons.close')} />
      )}

      <ModalBody variant="surface">
        {isLoading && (
          <div className="flex flex-col items-center justify-center gap-4 py-12 text-fg-muted" role="status">
            <Spinner size={40} className="text-accent" />
            <p>{t('common:sync.syncing')}</p>
          </div>
        )}

        {result && !isLoading && (
          <div className="flex flex-col gap-4">
            <Notice tone={isSuccess ? 'success' : 'danger'} role={isSuccess ? 'status' : 'alert'}>
              <p className="font-semibold">{isSuccess ? t('common:sync.success') : t('common:sync.failed')}</p>
              <p className="mt-0.5">
                {!result.test_success
                  ? t('common:sync.testFailed')
                  : !result.reload_success
                    ? t('common:sync.reloadFailed')
                    : t('common:sync.summary', {
                        total: result.total_hosts,
                        success: result.success_count,
                        failed: result.failed_count,
                      })}
              </p>
            </Notice>

            <ol className="flex flex-col gap-1">
              <StepRow state={result.failed_count === 0 ? 'ok' : 'failed'}>
                {t('common:sync.configGeneration')} ({result.success_count}/{result.total_hosts})
              </StepRow>
              <StepRow state={result.test_success ? 'ok' : 'failed'} output={result.test_error}>
                {t('common:sync.nginxTest')}
              </StepRow>
              <StepRow
                state={result.reload_success ? 'ok' : result.test_success ? 'failed' : 'skipped'}
                output={result.reload_error}
              >
                {t('common:sync.nginxReload')}
              </StepRow>
            </ol>

            {result.hosts.length > 0 && (
              <section className="flex flex-col gap-2">
                <h3 className="text-label text-fg-muted">{t('common:sync.hostDetails')}</h3>
                <ul className="flex max-h-64 flex-col gap-1 overflow-y-auto">
                  {result.hosts.map((host) => {
                    const expanded = expandedErrors.has(host.host_id)
                    const name = (
                      <span className="min-w-0 flex-1 truncate" title={host.domain_names.join(', ')}>
                        {host.domain_names[0]}
                        {host.domain_names.length > 1 && (
                          <span className="ms-1 text-fg-subtle">+{host.domain_names.length - 1}</span>
                        )}
                      </span>
                    )
                    return (
                      <li key={host.host_id} className="rounded-control-sm">
                        {host.success ? (
                          <div className="flex min-h-9 items-center gap-2 px-2 text-sm text-fg-muted">
                            <IconCheck size={16} className="text-success" label={t('common:status.success')} />
                            {name}
                          </div>
                        ) : (
                          <>
                            {/* A failed host opens its error output; it is a real button so the keyboard can reach it. */}
                            <button
                              type="button"
                              aria-expanded={expanded}
                              onClick={() => toggleError(host.host_id)}
                              disabled={!host.error}
                              className="flex min-h-9 w-full items-center gap-2 rounded-control-sm bg-danger-subtle px-2 text-start text-sm text-danger enabled:cursor-pointer"
                            >
                              <IconX size={16} label={t('common:status.failed')} />
                              {name}
                              {host.error && (
                                <IconChevronRight
                                  size={16}
                                  className={cx('transition-[rotate] duration-150 ease-out motion-reduce:transition-none', expanded && 'rotate-90')}
                                />
                              )}
                            </button>
                            {expanded && host.error && <ErrorOutput>{host.error}</ErrorOutput>}
                          </>
                        )}
                      </li>
                    )
                  })}
                </ul>
              </section>
            )}
          </div>
        )}
      </ModalBody>

      {!isLoading && (
        <ModalFooter>
          <Button variant="primary" onClick={onClose}>
            {t('common:buttons.close')}
          </Button>
        </ModalFooter>
      )}
    </ModalShell>
  )
}

type StepState = 'ok' | 'failed' | 'skipped'

/** One pipeline step: a shape-coded icon (with a spoken status) and, on failure, nginx's output. */
function StepRow({ state, output, children }: { state: StepState; output?: string; children: ReactNode }) {
  const { t } = useTranslation('common')
  return (
    <li className="flex flex-col gap-1">
      <div
        className={cx(
          'flex min-h-11 items-center gap-3 rounded-control px-3 text-sm font-medium',
          state === 'ok' && 'bg-success-subtle text-success',
          state === 'failed' && 'bg-danger-subtle text-danger',
          state === 'skipped' && 'bg-well text-fg-subtle',
        )}
      >
        {state === 'ok' && <IconCheck size={18} label={t('status.success')} />}
        {state === 'failed' && <IconX size={18} label={t('status.failed')} />}
        {state === 'skipped' && <span aria-hidden="true" className="size-[18px] shrink-0 rounded-full border-2 border-current" />}
        <span>{children}</span>
      </div>
      {output && <ErrorOutput className="ms-8">{output}</ErrorOutput>}
    </li>
  )
}

function ErrorOutput({ className, children }: { className?: string; children: ReactNode }) {
  return (
    <pre
      className={cx(
        'max-h-32 overflow-auto rounded-control-sm bg-well p-3 font-mono text-xs leading-relaxed break-words whitespace-pre-wrap text-fg',
        className,
      )}
    >
      {children}
    </pre>
  )
}
