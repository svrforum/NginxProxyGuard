import { useTranslation } from 'react-i18next'
import { Checkbox, Field, IconLock, Input, Notice, Section, Select } from './ui'
import type { CredentialValues, DNSProviderType } from './DNSProviderCredentialValues'

// The credential fields of each DNS provider type, for DNSProviderForm.
// Help that used to sit both in a tooltip and under the field is now only
// under the field (always visible); a stored secret shows as dots.

interface DNSProviderCredentialsProps {
  type: DNSProviderType
  values: CredentialValues
  onChange: <K extends keyof CredentialValues>(key: K, value: CredentialValues[K]) => void
  /** Editing a provider whose secrets are stored and not retyped yet. */
  showStoredNotice: boolean
  hasExistingCredentials: boolean
  hasStoredAwsKeys: boolean
  /** Infomaniak needs both fields unless stored ones are kept. */
  infomaniakRequired: boolean
  /** Inline errors, by field. */
  errors?: Partial<Record<keyof CredentialValues, string>>
}

const STORED = '••••••••'

export function DNSProviderCredentials({
  type,
  values: v,
  onChange,
  showStoredNotice,
  hasExistingCredentials,
  hasStoredAwsKeys,
  infomaniakRequired,
  errors,
}: DNSProviderCredentialsProps) {
  const { t } = useTranslation('certificates')
  const f = (key: string) => t(`dnsProviders.form.${key}`)
  const text = (key: keyof CredentialValues) => ({
    value: v[key] as string,
    onChange: (e: { target: { value: string } }) => onChange(key, e.target.value),
  })
  const secret = (placeholderKey?: string) => (hasExistingCredentials ? STORED : placeholderKey ? f(placeholderKey) : '')

  if (type === 'manual') {
    return (
      <Notice tone="info">
        <p className="font-semibold">{f('manual.title')}</p>
        <p className="mt-0.5">{f('manual.desc')}</p>
      </Notice>
    )
  }

  const stored = showStoredNotice && (
    <Notice tone="info" icon={<IconLock />}>
      {f('credentialsConfigured')}
    </Notice>
  )

  return (
    <Section title={f(`${type}.title`)} description={type === 'infomaniak' ? f('infomaniak.help') : undefined}>
      {stored}

      {type === 'cloudflare' && (
        <>
          <Field label={f('cloudflare.apiToken')} hint={f('cloudflare.apiTokenHelp')}>
            <Input type="password" autoComplete="new-password" {...text('cfApiToken')} placeholder={secret('cloudflare.apiTokenPlaceholder')} />
          </Field>
          <Field
            label={
              <>
                {f('cloudflare.zoneId')} <span className="font-normal text-fg-subtle">({f('cloudflare.optional')})</span>
              </>
            }
            hint={f('cloudflare.zoneIdHelp')}
          >
            <Input type="text" {...text('cfZoneId')} placeholder={f('cloudflare.zoneIdPlaceholder')} />
          </Field>
          <div className="flex flex-col gap-4 border-t border-subtle pt-4">
            <p className="text-caption text-fg-subtle">{f('cloudflare.orGlobalKey')}</p>
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label={f('cloudflare.apiKey')}>
                <Input type="password" autoComplete="new-password" {...text('cfApiKey')} placeholder={secret()} />
              </Field>
              <Field label={f('cloudflare.email')}>
                <Input type="email" {...text('cfEmail')} />
              </Field>
            </div>
          </div>
        </>
      )}

      {type === 'route53' && (
        <>
          <Checkbox
            checked={v.awsUseDefaultCredentials}
            onChange={(e) => onChange('awsUseDefaultCredentials', e.target.checked)}
            label={
              <>
                <span className="block font-medium text-fg">{f('route53.useDefaultCredentials')}</span>
                <span className="block text-caption text-fg-subtle">{f('route53.useDefaultCredentialsHelp')}</span>
              </>
            }
          />
          {!v.awsUseDefaultCredentials && (
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label={f('route53.accessKeyId')}>
                <Input type="text" autoComplete="off" {...text('awsAccessKeyId')} placeholder={hasStoredAwsKeys ? STORED : ''} />
              </Field>
              <Field label={f('route53.secretAccessKey')}>
                <Input type="password" autoComplete="new-password" {...text('awsSecretAccessKey')} placeholder={hasStoredAwsKeys ? STORED : ''} />
              </Field>
            </div>
          )}
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={f('route53.region')}>
              <Input type="text" {...text('awsRegion')} />
            </Field>
            <Field label={f('route53.hostedZoneId')}>
              <Input type="text" {...text('awsHostedZoneId')} />
            </Field>
          </div>
        </>
      )}

      {type === 'duckdns' && (
        <Field label={f('duckdns.token')} hint={f('duckdns.tokenHelp')}>
          <Input type="password" autoComplete="new-password" {...text('duckdnsToken')} placeholder={secret('duckdns.tokenPlaceholder')} />
        </Field>
      )}

      {type === 'dynu' && (
        <Field label={f('dynu.apiKey')} hint={f('dynu.apiKeyHelp')}>
          <Input type="password" autoComplete="new-password" {...text('dynuApiKey')} placeholder={secret('dynu.apiKeyPlaceholder')} />
        </Field>
      )}

      {type === 'infomaniak' && (
        <>
          <Field label={f('infomaniak.username')} error={errors?.infomaniakUsername}>
            <Input type="text" autoComplete="off" {...text('infomaniakUsername')} placeholder={secret()} required={infomaniakRequired} />
          </Field>
          <Field label={f('infomaniak.password')} error={errors?.infomaniakPassword}>
            <Input type="password" autoComplete="new-password" {...text('infomaniakPassword')} placeholder={secret()} required={infomaniakRequired} />
          </Field>
        </>
      )}

      {type === 'ionos' && (
        <>
          <Field label={f('ionos.apiKeyPrefix')} hint={f('ionos.apiKeyPrefixHelp')}>
            <Input type="text" autoComplete="off" {...text('ionosKeyPrefix')} placeholder={secret('ionos.apiKeyPrefixPlaceholder')} />
          </Field>
          <Field label={f('ionos.apiKey')} hint={f('ionos.apiKeyHelp')}>
            <Input type="password" autoComplete="new-password" {...text('ionosApiKey')} placeholder={secret('ionos.apiKeyPlaceholder')} />
          </Field>
        </>
      )}

      {type === 'ovh' && (
        <>
          <Field label={f('ovh.endpoint')} hint={f('ovh.endpointHelp')}>
            <Select value={v.ovhEndpoint} onChange={(e) => onChange('ovhEndpoint', e.target.value)}>
              <option value="ovh-eu">{f('ovh.endpoints.eu')}</option>
              <option value="ovh-ca">{f('ovh.endpoints.ca')}</option>
              <option value="ovh-us">{f('ovh.endpoints.us')}</option>
            </Select>
          </Field>
          <Field label={f('ovh.applicationKey')} hint={f('ovh.applicationKeyHelp')}>
            <Input type="text" autoComplete="off" {...text('ovhAppKey')} placeholder={secret('ovh.applicationKeyPlaceholder')} />
          </Field>
          <Field label={f('ovh.applicationSecret')} hint={f('ovh.applicationSecretHelp')}>
            <Input type="password" autoComplete="new-password" {...text('ovhAppSecret')} placeholder={secret('ovh.applicationSecretPlaceholder')} />
          </Field>
          <Field label={f('ovh.consumerKey')} hint={f('ovh.consumerKeyHelp')}>
            <Input type="password" autoComplete="new-password" {...text('ovhConsumerKey')} placeholder={secret('ovh.consumerKeyPlaceholder')} />
          </Field>
        </>
      )}
    </Section>
  )
}
