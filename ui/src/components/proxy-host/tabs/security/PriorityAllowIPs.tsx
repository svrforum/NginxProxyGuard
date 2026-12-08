import type { GeoDataState } from '../../types'
import { useTranslation } from 'react-i18next'
import { HelpTip } from '../../../common/HelpTip'
import { DnsHostnamesField, type DnsListDomains } from '../../../common/dns/DnsHostnamesField'
import { IgnoredEntries } from '../../../common/dns/IgnoredEntries'
import { domainLikeEntries, ignoredStillIn, withName, withoutLine } from '../../../common/dns/dnsListField'
import { allowedIPLines, isIPOrCIDR, splitAllowedIPs } from './priorityAllowEntries'
import { Badge, IconInfo, Textarea } from '../../../ui'

/** The priority allow domains of the screen that saves them (#320). */
export interface PriorityAllowDomains extends DnsListDomains {
  /** Entries of the stored allowed_ips the configs leave out (the GET's allowed_ips_ignored). */
  ignored: string[] | null | undefined
}

interface PriorityAllowIPsProps {
  allowedIPsInput: string
  setAllowedIPsInput: (value: string) => void
  geoData: GeoDataState
  setGeoData: React.Dispatch<React.SetStateAction<GeoDataState>>
  domains: PriorityAllowDomains
}

export function PriorityAllowIPs({
  allowedIPsInput,
  setAllowedIPsInput,
  geoData,
  setGeoData,
  domains,
}: PriorityAllowIPsProps) {
  const { t } = useTranslation(['proxyHost', 'dnsEntries'])
  const { ignored: storedIgnored, ...field } = domains
  const lines = allowedIPLines(allowedIPsInput)
  // Entries an older version saved that are not an address (#320). nginx
  // never used them; they are sent back as they are (the API takes a stored
  // entry back) and listed below until the operator moves or removes them.
  const stored = new Set(storedIgnored ?? [])
  const ignored = ignoredStillIn(storedIgnored, lines)
  // Other lines that are not an IP address or CIDR range are shown here and
  // left out of geoData, so they are not saved (the API would refuse them).
  const invalidEntries = splitAllowedIPs(lines).invalid.filter((entry) => !stored.has(entry))
  const typedDomains = domainLikeEntries(invalidEntries)
  const names = geoData.allowed_hostnames ?? []
  const ipCount = (geoData.allowed_ips ?? []).filter(isIPOrCIDR).length

  const setText = (text: string) => {
    setAllowedIPsInput(text)
    const ips = allowedIPLines(text).filter((entry) => isIPOrCIDR(entry) || stored.has(entry))
    setGeoData((prev) => ({ ...prev, allowed_ips: ips }))
  }

  return (
    <>
      <div className="flex min-w-0 flex-col gap-1.5">
        <p className="flex flex-wrap items-center gap-2 text-caption text-fg-subtle">
          <Badge>{t('form.security.priorityAllowIPs.overrideTag')}</Badge>
          <span className="inline-flex items-center">
            {t('form.security.priorityAllowIPs.description')}
            <HelpTip contentKey="help.security.priorityAllowIPs" />
          </span>
        </p>
        <Textarea
          value={allowedIPsInput}
          aria-label={t('form.security.priorityAllowIPs.title')}
          invalid={invalidEntries.length > 0}
          onChange={(e) => setText(e.target.value)}
          placeholder={t('form.security.priorityAllowIPs.placeholder')}
          rows={3}
          spellCheck={false}
          className="font-mono"
        />
        {invalidEntries.length > 0 && (
          <p role="alert" className="text-caption break-all text-danger">
            {t('form.security.priorityAllowIPs.invalidEntries', { entries: invalidEntries.slice(0, 5).join(', ') })}
            {invalidEntries.length > 5 && ` (+${invalidEntries.length - 5})`}
            {typedDomains.length > 0 && (
              <span className="mt-1 block">
                {t('dnsEntries:ipField.domainHint', { entries: typedDomains.slice(0, 5).join(', ') })}
              </span>
            )}
          </p>
        )}
        {ignored.length > 0 && (
          <IgnoredEntries
            entries={ignored}
            disabled={!field.canWrite}
            onMove={(entry, name) => {
              setText(withoutLine(allowedIPsInput, entry))
              setGeoData((prev) => ({ ...prev, allowed_hostnames: withName(prev.allowed_hostnames, name) }))
            }}
            onRemove={(entry) => setText(withoutLine(allowedIPsInput, entry))}
          />
        )}
        <p className="flex items-start gap-1.5 text-caption text-fg-muted">
          <IconInfo size={14} className="mt-0.5 shrink-0 text-fg-subtle" />
          <span>
            {t('form.security.priorityAllowIPs.note')}
            {ipCount + names.length > 0 && (
              <span className="ms-1 font-semibold">({t('form.security.priorityAllowIPs.registeredCount', { count: ipCount + names.length })})</span>
            )}
          </span>
        </p>
      </div>
      <div className="border-t border-subtle pt-4">
        <DnsHostnamesField
          {...field}
          names={names}
          onChange={(next) => setGeoData((prev) => ({ ...prev, allowed_hostnames: next }))}
          note={t('dnsEntries:notes.priorityAllow')}
        />
      </div>
    </>
  )
}
