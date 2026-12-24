import { useEffect, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  Button,
  IconCheck,
  IconChevronRight,
  IconX,
  ModalFooter,
  ModalHeader,
  ModalShell,
  Notice,
  Spinner,
  cx,
} from '../ui'

interface SaveProgressModalProps {
  isOpen: boolean
  currentStep: number
  error?: string | null
  errorDetails?: string | null
  onClose?: () => void
}

interface Step {
  key: string
  label: string
  description: string
}

export function SaveProgressModal({ isOpen, currentStep, error, errorDetails, onClose }: SaveProgressModalProps) {
  const { t } = useTranslation(['proxyHost', 'common'])
  const [elapsedTime, setElapsedTime] = useState(0)
  const [showDetails, setShowDetails] = useState(false)

  const titleId = useId()

  // Simplified 3-step process
  const steps: Step[] = [
    {
      key: 'server',
      label: t('saveProgress.steps.server'),
      description: t('saveProgress.steps.serverDesc'),
    },
    {
      key: 'additional',
      label: t('saveProgress.steps.additional'),
      description: t('saveProgress.steps.additionalDesc'),
    },
    {
      key: 'complete',
      label: t('saveProgress.steps.complete'),
      description: t('saveProgress.steps.completeDesc'),
    },
  ]

  useEffect(() => {
    if (!isOpen) {
      setElapsedTime(0)
      return
    }

    const interval = setInterval(() => {
      setElapsedTime((prev) => prev + 0.1)
    }, 100)

    return () => clearInterval(interval)
  }, [isOpen])

  const getStepStatus = (index: number) => {
    if (error && index === currentStep) return 'error'
    if (index < currentStep) return 'completed'
    if (index === currentStep) return 'active'
    return 'pending'
  }

  // ESC and Close only once there is something to read.
  const canClose = !!error && !!onClose

  return (
    <ModalShell
      isOpen={isOpen}
      onClose={() => {
        if (canClose) onClose?.()
      }}
      closeOnBackdrop={false}
      labelledById={titleId}
      panelClassName="max-w-md"
    >
      <ModalHeader
        titleId={titleId}
        title={t('saveProgress.titleUpdate')}
        className="pb-3"
      >
        <span className="text-sm text-fg-subtle tabular-nums">{elapsedTime.toFixed(1)}s</span>
      </ModalHeader>

      <div className="flex flex-col gap-4 px-6 pb-5">
        {/* Progress Steps */}
        <ol className="flex flex-col gap-1">
          {steps.map((step, index) => {
            const status = getStepStatus(index)
            return (
              <li
                key={step.key}
                className={cx(
                  'flex items-start gap-3 rounded-control px-3 py-2.5',
                  status === 'active' && 'bg-well',
                )}
              >
                <StepIcon status={status} />
                <div className="min-w-0 flex-1">
                  <div
                    className={cx(
                      'text-sm font-semibold',
                      status === 'error' ? 'text-danger' : status === 'pending' ? 'text-fg-subtle' : 'text-fg',
                    )}
                  >
                    {step.label}
                  </div>
                  {(status === 'active' || status === 'error') && (
                    <div className="mt-0.5 text-caption text-fg-muted">
                      {status === 'error' ? error : step.description}
                    </div>
                  )}
                </div>
              </li>
            )
          })}
        </ol>

        {/* Error Details */}
        {error && (
          <Notice tone="danger" role="alert">
            <h4 className="font-semibold">{error}</h4>
            {errorDetails && (
              <div className="mt-2">
                <button
                  type="button"
                  onClick={() => setShowDetails(!showDetails)}
                  aria-expanded={showDetails}
                  className="inline-flex items-center gap-1 text-caption font-semibold underline-offset-2 hover:underline"
                >
                  <IconChevronRight
                    size={14}
                    className={cx('transition-[rotate] duration-150 ease-out', showDetails && 'rotate-90')}
                  />
                  {showDetails ? t('saveProgress.hideDetails', 'Hide Details') : t('saveProgress.showDetails', 'Show Details')}
                </button>
                {showDetails && <pre className={detailsClass}>{errorDetails}</pre>}
              </div>
            )}
          </Notice>
        )}

      </div>

      {/* Error Actions */}
      {canClose && (
        <ModalFooter>
          <Button variant="primary" onClick={onClose}>
            {t('common:buttons.close')}
          </Button>
        </ModalFooter>
      )}
    </ModalShell>
  )
}

/** nginx's own output: monospace, scrolls inside the notice instead of stretching the dialog. */
const detailsClass =
  'mt-2 max-h-48 overflow-auto rounded-control-sm bg-surface p-3 font-mono text-micro leading-normal font-normal whitespace-pre-wrap break-words text-fg'

function StepIcon({ status }: { status: 'completed' | 'active' | 'error' | 'pending' }) {
  const ring = 'grid size-5 shrink-0 place-items-center rounded-full mt-px'
  if (status === 'completed') {
    return (
      <span className={cx(ring, 'bg-success text-on-accent')}>
        <IconCheck size={12} strokeWidth={3} />
      </span>
    )
  }
  if (status === 'active') return <Spinner size={20} className="mt-px shrink-0 text-accent" />
  if (status === 'error') {
    return (
      <span className={cx(ring, 'bg-danger-subtle text-danger')}>
        <IconX size={12} strokeWidth={3} />
      </span>
    )
  }
  return <span aria-hidden="true" className={cx(ring, 'border-2 border-control')} />
}
