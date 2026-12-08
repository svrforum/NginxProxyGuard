import type { Ref } from 'react'
import { useTranslation } from 'react-i18next'
import { Field, Textarea } from '../ui'

export interface PemValues {
  certificatePem: string
  privateKeyPem: string
  issuerPem: string
}

interface PemFieldsProps {
  values: PemValues
  onChange: (next: PemValues) => void
  /** Field-level errors; the message sits under the field it is about. */
  errors?: { certificatePem?: string; privateKeyPem?: string }
  certRef?: Ref<HTMLTextAreaElement>
  keyRef?: Ref<HTMLTextAreaElement>
}

const pem = 'font-mono'

function Required({ label }: { label: string }) {
  return (
    <>
      {label}
      <span aria-hidden="true" className="ms-0.5 text-danger">*</span>
    </>
  )
}

// Certificate, private key and optional issuer, as PEM text. Used by the new
// certificate form (custom upload) and the replace form.
export function PemFields({ values, onChange, errors, certRef, keyRef }: PemFieldsProps) {
  const { t } = useTranslation('certificates')
  const set = (key: keyof PemValues) => (e: { target: { value: string } }) => onChange({ ...values, [key]: e.target.value })

  return (
    <>
      <Field label={<Required label={t('form.certPem')} />} error={errors?.certificatePem}>
        <Textarea
          ref={certRef}
          value={values.certificatePem}
          onChange={set('certificatePem')}
          placeholder={'-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----'}
          rows={5}
          spellCheck={false}
          className={pem}
          required
        />
      </Field>
      <Field label={<Required label={t('form.privateKey')} />} error={errors?.privateKeyPem}>
        <Textarea
          ref={keyRef}
          value={values.privateKeyPem}
          onChange={set('privateKeyPem')}
          placeholder={'-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----'}
          rows={5}
          spellCheck={false}
          className={pem}
          required
        />
      </Field>
      <Field label={t('form.issuerPem')} hint={t('form.issuerHint')}>
        <Textarea
          value={values.issuerPem}
          onChange={set('issuerPem')}
          placeholder={'-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----'}
          rows={4}
          spellCheck={false}
          className={pem}
        />
      </Field>
    </>
  )
}
