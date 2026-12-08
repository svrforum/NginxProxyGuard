import { useId, useState, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { useTranslation } from 'react-i18next'
import { Button, Field, ModalBody, ModalFooter, ModalHeader, ModalShell, Notice, Textarea } from '../../ui'
import { RuleIdBadge } from './RuleParts'

export interface DisableReasonDialogProps {
  open: boolean
  title: string
  /** What switching the rule off affects ("모든 호스트에서…"). */
  warning?: string
  ruleId: ReactNode
  category?: string
  description: string
  reasonLabel: string
  optionalLabel: string
  placeholder: string
  cancelLabel: string
  confirmLabel: string
  /** Resolves when the rule is off; a rejection keeps the dialog open with the reason. */
  onConfirm: (reason: string | undefined) => Promise<unknown>
  onClose: () => void
}

/**
 * Asks for an optional reason before a rule is switched off. Portaled to
 * <body>: opened from inside another dialog, whose animated panel would clip it.
 */
export function DisableReasonDialog({
  open,
  title,
  warning,
  ruleId,
  category,
  description,
  reasonLabel,
  optionalLabel,
  placeholder,
  cancelLabel,
  confirmLabel,
  onConfirm,
  onClose,
}: DisableReasonDialogProps) {
  const { t } = useTranslation('common')
  const titleId = useId()
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const close = () => {
    if (busy) return
    setReason('')
    setError(null)
    onClose()
  }

  const submit = async () => {
    setBusy(true)
    setError(null)
    try {
      await onConfirm(reason.trim() || undefined)
      setReason('')
      onClose()
    } catch (err) {
      setError(err instanceof Error && err.message ? err.message : t('messages.updateFailed'))
    } finally {
      setBusy(false)
    }
  }

  return createPortal(
    <ModalShell isOpen={open} onClose={close} closeOnBackdrop={false} labelledById={titleId} panelClassName="max-w-md">
      <ModalHeader titleId={titleId} title={title} subtitle={warning} onClose={close} closeLabel={t('buttons.close')} />
      <form
        onSubmit={(e) => {
          e.preventDefault()
          void submit()
        }}
      >
        <ModalBody variant="surface">
          <div className="flex flex-col gap-1.5">
            <p className="flex flex-wrap items-center gap-2">
              <RuleIdBadge>{ruleId}</RuleIdBadge>
              {category && <span className="text-sm font-medium text-fg-muted">{category}</span>}
            </p>
            <p className="text-sm text-fg">{description}</p>
          </div>
          <Field
            label={
              <>
                {reasonLabel} <span className="font-normal text-fg-subtle">({optionalLabel})</span>
              </>
            }
          >
            <Textarea
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder={placeholder}
              rows={3}
              autoFocus
            />
          </Field>
          {error && (
            <Notice tone="danger" role="alert">
              <p className="font-semibold">{t('messages.updateFailed')}</p>
              <p className="mt-0.5 text-caption break-all">{error}</p>
            </Notice>
          )}
        </ModalBody>
        <ModalFooter>
          <Button onClick={close} disabled={busy}>
            {cancelLabel}
          </Button>
          <Button type="submit" variant="dangerSolid" loading={busy}>
            {confirmLabel}
          </Button>
        </ModalFooter>
      </form>
    </ModalShell>,
    document.body,
  )
}
