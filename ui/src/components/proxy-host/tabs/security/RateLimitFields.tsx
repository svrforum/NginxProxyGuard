import { useTranslation } from 'react-i18next'
import { DnsHostnamesField, type DnsListDomains } from '../../../common/dns/DnsHostnamesField'
import { Field, Input, Select } from '../../../ui'

// The value fields shared by the per-host rate limit and the global default.
// The nginx limit_req zone name is derived per-host server-side, so it is not
// part of the editable field set here.
export interface RateLimitFieldValues {
  requests_per_second: number
  burst_size: number
  limit_by: string
  limit_response: number
  whitelist_ips: string
  // Domains exempt like whitelist_ips (#320).
  whitelist_hostnames: string[]
}

interface RateLimitFieldsProps {
  values: RateLimitFieldValues
  onChange: (patch: Partial<RateLimitFieldValues>) => void
  /** The exception domains' state, permission and confirm route, from the screen that saves them. */
  domains: DnsListDomains
}

/**
 * The editable rate-limit fields (requests/s, burst, limit-by, response code,
 * whitelist IPs and domains). Shared between the per-host override
 * (ProtectionTab) and the global default manager so both stay in lock-step
 * (#198 slice 5).
 */
export function RateLimitFields({ values, onChange, domains }: RateLimitFieldsProps) {
  const { t } = useTranslation(['proxyHost', 'dnsEntries'])

  return (
    <div className="flex flex-col gap-4">
      <div className="grid grid-cols-2 gap-3">
        <Field label={t('form.protection.rateLimit.requestsPerSecond')}>
          <Input
            type="number"
            value={values.requests_per_second}
            onChange={(e) => onChange({ requests_per_second: Number(e.target.value) })}
          />
        </Field>
        <Field label={t('form.protection.rateLimit.burst')}>
          <Input
            type="number"
            value={values.burst_size}
            onChange={(e) => onChange({ burst_size: Number(e.target.value) })}
          />
        </Field>
        <Field label={t('form.protection.rateLimit.limitBy')}>
          <Select value={values.limit_by} onChange={(e) => onChange({ limit_by: e.target.value })}>
            <option value="ip">{t('form.protection.rateLimit.limitByOptions.ip')}</option>
            <option value="uri">{t('form.protection.rateLimit.limitByOptions.uri')}</option>
            <option value="ip_uri">{t('form.protection.rateLimit.limitByOptions.ipUri')}</option>
          </Select>
        </Field>
        <Field label={t('form.protection.rateLimit.responseCode')}>
          <Select value={values.limit_response} onChange={(e) => onChange({ limit_response: Number(e.target.value) })}>
            <option value={429}>429 Too Many Requests</option>
            <option value={503}>503 Service Unavailable</option>
          </Select>
        </Field>
      </div>

      <Field label={t('form.protection.rateLimit.whitelistIPs')}>
        <Input
          type="text"
          value={values.whitelist_ips}
          onChange={(e) => onChange({ whitelist_ips: e.target.value })}
          placeholder="192.168.1.1, 10.0.0.0/8"
          spellCheck={false}
          className="font-mono"
        />
      </Field>

      <DnsHostnamesField
        {...domains}
        names={values.whitelist_hostnames}
        onChange={(names) => onChange({ whitelist_hostnames: names })}
        note={t('dnsEntries:notes.rateLimit')}
      />
    </div>
  )
}
