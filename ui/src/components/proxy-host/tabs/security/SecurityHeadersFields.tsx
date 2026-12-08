import { useId } from 'react'
import type { CreateSecurityHeadersRequest } from '../../../../types/security'
import { useTranslation } from 'react-i18next'
import { HelpTip } from '../../../common/HelpTip'
import { Field, Notice, Select } from '../../../ui'
import { OptionCheckbox } from '../../OptionCheckbox'

/**
 * The security-headers option fields (HSTS, X-Frame-Options, Referrer-Policy,
 * X-Content-Type-Options, X-XSS-Protection), shared by the per-host section
 * (override mode) and the GlobalSecurityHeadersManager. Generic over any state
 * extending CreateSecurityHeadersRequest so both drive it. The enable/inherit
 * wrapper is the parent's responsibility.
 */
interface SecurityHeadersFieldsProps<T extends CreateSecurityHeadersRequest> {
  data: T
  setData: React.Dispatch<React.SetStateAction<T>>
}

export function SecurityHeadersFields<T extends CreateSecurityHeadersRequest>({
  data,
  setData,
}: SecurityHeadersFieldsProps<T>) {
  const { t } = useTranslation(['proxyHost', 'common'])
  const fid = useId()

  const labelWithHelp = (label: string, helpKey: string) => (
    <span className="inline-flex items-center">
      {label}
      <HelpTip contentKey={helpKey} />
    </span>
  )

  return (
    <div className="flex flex-col gap-4">
      {/* HSTS Settings */}
      <div className="flex min-w-0 flex-col gap-2.5 rounded-control bg-well px-4 py-3.5">
        <span className="text-label text-fg-muted">
          {labelWithHelp(t('form.protection.securityHeaders.hsts'), 'help.protection.securityHeadersDetail.hsts')}
        </span>
        <div className="grid gap-x-7 gap-y-2.5 sm:grid-cols-2">
          <OptionCheckbox
            id={`${fid}-hsts`}
            checked={data.hsts_enabled ?? false}
            onChange={(checked) => setData((prev) => ({ ...prev, hsts_enabled: checked }))}
            title={t('form.protection.securityHeaders.hstsEnabled')}
          />
          <OptionCheckbox
            id={`${fid}-hsts-sub`}
            checked={data.hsts_include_subdomains ?? false}
            onChange={(checked) => setData((prev) => ({ ...prev, hsts_include_subdomains: checked }))}
            title={t('form.protection.securityHeaders.includeSubdomains')}
            titleExtra={<HelpTip contentKey="help.protection.securityHeadersDetail.includeSubdomains" />}
          />
        </div>
      </div>

      {/* X-Frame-Options and Referrer Policy */}
      <div className="grid gap-3 sm:grid-cols-2">
        <Field
          htmlFor={`${fid}-headers-1`}
          label={labelWithHelp(t('form.protection.securityHeaders.xFrameOptions'), 'help.protection.securityHeadersDetail.xFrameOptions')}
        >
          <Select
            id={`${fid}-headers-1`}
            value={data.x_frame_options ?? 'SAMEORIGIN'}
            onChange={(e) => setData((prev) => ({ ...prev, x_frame_options: e.target.value }))}
          >
            <option value="DENY">DENY</option>
            <option value="SAMEORIGIN">SAMEORIGIN</option>
            <option value="">{t('common:misc.none')}</option>
          </Select>
        </Field>
        <Field
          htmlFor={`${fid}-headers-2`}
          label={labelWithHelp(t('form.protection.securityHeaders.referrerPolicy'), 'help.protection.securityHeadersDetail.referrerPolicy')}
        >
          <Select
            id={`${fid}-headers-2`}
            value={data.referrer_policy ?? 'strict-origin-when-cross-origin'}
            onChange={(e) => setData((prev) => ({ ...prev, referrer_policy: e.target.value }))}
          >
            <option value="no-referrer">no-referrer</option>
            <option value="strict-origin">strict-origin</option>
            <option value="strict-origin-when-cross-origin">strict-origin-when-cross-origin</option>
          </Select>
        </Field>
      </div>

      {/* Additional Checkboxes */}
      <div className="grid gap-x-7 gap-y-2.5 sm:grid-cols-2">
        <OptionCheckbox
          id={`${fid}-nosniff`}
          checked={data.x_content_type_options ?? false}
          onChange={(checked) => setData((prev) => ({ ...prev, x_content_type_options: checked }))}
          title={t('form.protection.securityHeaders.xContentType')}
          titleExtra={<HelpTip contentKey="help.protection.securityHeadersDetail.xContentType" />}
        />
        <OptionCheckbox
          id={`${fid}-xss`}
          checked={data.x_xss_protection ?? false}
          onChange={(checked) => setData((prev) => ({ ...prev, x_xss_protection: checked }))}
          title={t('form.protection.securityHeaders.xssProtection')}
          titleExtra={<HelpTip contentKey="help.protection.securityHeadersDetail.xssProtection" />}
        />
      </div>

      {/* Advanced Headers Notice */}
      <Notice tone="warning">
        <p className="font-semibold">{t('form.protection.securityHeaders.advancedHeadersTitle')}</p>
        <p className="mt-0.5 text-caption">{t('form.protection.securityHeaders.advancedHeadersDesc')}</p>
      </Notice>
    </div>
  )
}
