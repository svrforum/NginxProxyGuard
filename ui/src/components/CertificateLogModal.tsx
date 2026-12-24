import { useEffect, useId, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getCertificateLogs } from '../api/certificates'
import { ModalShell } from './common/ModalShell'
import type { Certificate, CertificateLog, CertificateLogResponse } from '../types/certificate'
import { StatusBadge } from './certificate/CertificateBadges'
import { LogLines } from './certificate/LogLines'
import { Button, ModalBody, ModalFooter, ModalHeader, Notice, Spinner } from './ui'

interface CertificateLogModalProps {
  isOpen?: boolean
  certificateId: string | null
  onClose: () => void
  onComplete?: (success: boolean) => void
  /** Which job the log belongs to; picks the default title and the footer wording. */
  kind?: 'issuance' | 'renewal'
  title?: string
  subtitle?: string
}

export function CertificateLogModal({ isOpen = true, certificateId, onClose, onComplete, kind = 'issuance', title, subtitle }: CertificateLogModalProps) {
  const { t } = useTranslation(['common', 'certificates'])
  const titleId = useId()
  const [logs, setLogs] = useState<CertificateLog[]>([])
  const [status, setStatus] = useState<Certificate['status']>('pending')
  const [isComplete, setIsComplete] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const logContainerRef = useRef<HTMLDivElement>(null)
  const pollIntervalRef = useRef<number | null>(null)

  const loadFailed = error !== null
  // Only allow closing (ESC / backdrop / button) once the operation finished.
  const canClose = isComplete || loadFailed
  const handleClose = () => {
    if (canClose) onClose()
  }

  // Poll for logs
  useEffect(() => {
    if (!isOpen || !certificateId) {
      setLogs([])
      setStatus('pending')
      setIsComplete(false)
      setError(null)
      return
    }

    const fetchLogs = async () => {
      try {
        const response: CertificateLogResponse = await getCertificateLogs(certificateId)
        setLogs(response.logs || [])
        setStatus(response.status)
        setIsComplete(response.is_complete)

        if (response.is_complete) {
          // Stop polling when complete
          if (pollIntervalRef.current) {
            clearInterval(pollIntervalRef.current)
            pollIntervalRef.current = null
          }
          // Notify parent
          onComplete?.(response.status === 'issued')
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : '')
      }
    }

    // Initial fetch
    fetchLogs()

    // Start polling every 3 seconds
    pollIntervalRef.current = window.setInterval(fetchLogs, 3000)

    return () => {
      if (pollIntervalRef.current) {
        clearInterval(pollIntervalRef.current)
        pollIntervalRef.current = null
      }
    }
  }, [isOpen, certificateId, onComplete])

  // Auto-scroll to bottom when new logs arrive
  useEffect(() => {
    if (logContainerRef.current) {
      logContainerRef.current.scrollTop = logContainerRef.current.scrollHeight
    }
  }, [logs])

  const header = {
    title: title || t(`certificates:${kind}.title`),
    subtitle: subtitle || t(`certificates:${kind}.subtitle`),
    titleId,
  }

  // The footer line follows the outcome, never claims success for a failed job.
  const failed = isComplete && status !== 'issued'
  const outcome = loadFailed
    ? t('certificates:issuance.logsUnavailable')
    : !isComplete
      ? t(`certificates:${kind}.inProgress`)
      : failed
        ? t(`certificates:${kind}.failed`)
        : t(`certificates:${kind}.completed`)

  return (
    <ModalShell isOpen={isOpen} onClose={handleClose} closeOnBackdrop={canClose} panelClassName="max-w-2xl" labelledById={titleId} bodyScroll>
      {/* The × appears only once the job finished, like the Close button. */}
      {canClose ? (
        <ModalHeader {...header} onClose={onClose} closeLabel={t('common:buttons.close')}>
          <StatusBadge status={status} />
        </ModalHeader>
      ) : (
        <ModalHeader {...header}>
          <StatusBadge status={status} />
        </ModalHeader>
      )}

      <ModalBody variant="surface" className="pt-2.5">
        {loadFailed && (
          <Notice role="alert" tone="danger">
            <span className="break-words">{error || t('certificates:issuance.logsFailed')}</span>
          </Notice>
        )}

        {/* The log scrolls inside its own box; the newest line stays in view. */}
        <LogLines
          ref={logContainerRef}
          logs={logs}
          className="h-[min(26rem,55vh)]"
          empty={
            !loadFailed && (
              <div className="flex h-full flex-col items-center justify-center gap-2 font-sans text-sm text-fg-subtle">
                <Spinner size={24} />
                <p>{t('certificates:issuance.waiting')}</p>
              </div>
            )
          }
          footer={
            !isComplete &&
            logs.length > 0 && (
              <div className="mt-2 flex items-center gap-2 font-sans text-caption text-fg-subtle">
                <Spinner size={14} />
                {t('certificates:issuance.processing')}
              </div>
            )
          }
        />
      </ModalBody>

      <ModalFooter className="justify-between">
        <p role="status" className={`min-w-0 flex-1 text-caption ${failed || loadFailed ? 'text-danger' : 'text-fg-subtle'}`}>
          {outcome}
        </p>
        <Button variant={canClose ? 'primary' : 'secondary'} onClick={onClose} disabled={!canClose}>
          {canClose ? t('common:buttons.close') : t('certificates:issuance.pleaseWait')}
        </Button>
      </ModalFooter>
    </ModalShell>
  )
}
