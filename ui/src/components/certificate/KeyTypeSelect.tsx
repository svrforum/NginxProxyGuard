import { useTranslation } from 'react-i18next'
import type { CertificateKeyType } from '../../types/certificate'
import { HelpTip } from '../common/HelpTip'
import { Field, Select } from '../ui'

const KEY_TYPES: CertificateKeyType[] = ['rsa2048', 'ec256', 'ec384']

interface KeyTypeSelectProps {
  value?: CertificateKeyType
  onChange: (keyType: CertificateKeyType) => void
  // Kept for the proxy host form, which passes it. Both forms now use the
  // shared Field, so it no longer changes the look.
  compact?: boolean
}

// The key type a new Let's Encrypt certificate is issued with (#364).
export function KeyTypeSelect({ value, onChange }: KeyTypeSelectProps) {
  const { t } = useTranslation('certificates')
  return (
    <Field
      label={
        <span className="inline-flex items-center">
          {t('form.keyType')}
          <HelpTip contentKey="help.keyType" ns="certificates" />
        </span>
      }
    >
      <Select value={value ?? 'rsa2048'} onChange={(e) => onChange(e.target.value as CertificateKeyType)}>
        {KEY_TYPES.map((keyType) => (
          <option key={keyType} value={keyType}>
            {t(`keyTypes.${keyType}`)}
            {keyType === 'rsa2048' ? t('form.defaultSuffix') : ''}
          </option>
        ))}
      </Select>
    </Field>
  )
}
