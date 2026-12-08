import { useId, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation } from '@tanstack/react-query'
import { updateCertificate } from '../api/certificates'
import { ModalShell } from './common/ModalShell'
import type { UploadCertificateRequest } from '../types/certificate'
import { PemFields, type PemValues } from './certificate/PemFields'
import { useDiscardGuard } from '../hooks/useDiscardGuard'
import { Button, ModalBody, ModalFooter, ModalHeader, Notice, Section } from './ui'

interface CertificateUpdateFormProps {
  certificateId: string
  onClose: () => void
  onSuccess: () => void
}

export default function CertificateUpdateForm({ certificateId, onClose, onSuccess }: CertificateUpdateFormProps) {
  const { t } = useTranslation(['certificates', 'common'])
  const titleId = useId()
  const [pem, setPem] = useState<PemValues>({ certificatePem: '', privateKeyPem: '', issuerPem: '' })
  const [error, setError] = useState('')
  const [fieldErrors, setFieldErrors] = useState<{ certificatePem?: string; privateKeyPem?: string }>({})
  const certRef = useRef<HTMLTextAreaElement>(null)
  const keyRef = useRef<HTMLTextAreaElement>(null)

  const updateMutation = useMutation({
    mutationFn: (data: UploadCertificateRequest) => updateCertificate(certificateId, data),
    onSuccess: () => {
      onSuccess()
    },
    onError: (err: Error) => {
      setError(err.message || t('form.errors.update'))
    },
  })

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    setError('')

    // The message sits under the missing field, and focus goes to the first one.
    const errors = {
      certificatePem: pem.certificatePem ? undefined : t('form.errors.certKeyRequired'),
      privateKeyPem: pem.privateKeyPem ? undefined : t('form.errors.certKeyRequired'),
    }
    setFieldErrors(errors)
    if (errors.certificatePem || errors.privateKeyPem) {
      ;(errors.certificatePem ? certRef : keyRef).current?.focus()
      return
    }

    const uploadData: UploadCertificateRequest = {
      domain_names: [],
      certificate_pem: pem.certificatePem,
      private_key_pem: pem.privateKeyPem,
      issuer_pem: pem.issuerPem || undefined,
    }
    updateMutation.mutate(uploadData)
  }

  // Block backdrop/ESC close while a request is in flight, mirroring the disabled close button.
  const handleClose = () => {
    if (!updateMutation.isPending) onClose()
  }
  // Esc and × ask before throwing typed input away; Cancel stays a plain close.
  const requestClose = useDiscardGuard(
    JSON.stringify(pem),
    onClose,
    { title: t('form.discardConfirm'), confirmLabel: t('form.discard') },
    updateMutation.isPending,
  )

  return (
    <ModalShell isOpen onClose={requestClose} closeOnBackdrop={false} panelClassName="max-w-2xl" labelledById={titleId} bodyScroll>
      <form onSubmit={handleSubmit} noValidate className="flex min-h-0 flex-1 flex-col">
        <ModalHeader title={t('form.updateTitle')} titleId={titleId} onClose={requestClose} closeLabel={t('common:buttons.close')} />

        <ModalBody>
          {error && (
            <Notice role="alert" tone="danger">
              <span className="break-words">{error}</span>
            </Notice>
          )}
          <Section title={t('form.uploadTitle')}>
            <PemFields values={pem} onChange={setPem} errors={fieldErrors} certRef={certRef} keyRef={keyRef} />
          </Section>
        </ModalBody>

        <ModalFooter>
          <Button onClick={handleClose} disabled={updateMutation.isPending}>
            {t('form.cancel')}
          </Button>
          <Button type="submit" variant="primary" loading={updateMutation.isPending}>
            {t('list.update')}
          </Button>
        </ModalFooter>
      </form>
    </ModalShell>
  )
}
