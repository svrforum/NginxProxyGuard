import { useId } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { fetchObservations, observationsKey } from '../../../../api/observation'
import { usePermissions } from '../../../../hooks/usePermissions'
import { useProtection } from '../../../../hooks/useProtection'
import type { CreateProxyHostRequest } from '../../../../types/proxy-host'
import type { HostProtection } from '../../../../types/protection'
import { HelpTip } from '../../../common/HelpTip'
import { LevelPicker } from '../../../protection/LevelPicker'
import type { LevelValues } from '../../../protection/levels'
import { ProtectionBadge } from '../../../protection/ProtectionBadge'
import { Section, buttonClasses } from '../../../ui'
import { OptionCheckbox } from '../../OptionCheckbox'

interface AttackProtectionProps {
  hostId: string
  /** What nginx runs for this host now. */
  now?: HostProtection
  formData: CreateProxyHostRequest
  setFormData: React.Dispatch<React.SetStateAction<CreateProxyHostRequest>>
}

/** How this host is checked for attacks: what runs, what it found, and the level to choose. */
export function AttackProtection({ hostId, now, formData, setFormData }: AttackProtectionProps) {
  const { t } = useTranslation(['protection', 'proxyHost', 'common'])
  const { can } = usePermissions()
  const id = useId()
  const { data: overview } = useProtection()
  const { data: counts } = useQuery({ queryKey: observationsKey, queryFn: fetchObservations, enabled: can('waf:read') && now?.waf === 'log_only' })
  const seen = counts?.[hostId]?.would_block ?? 0

  const values: LevelValues = {
    exploits: formData.block_exploits ?? false,
    waf: !formData.waf_enabled ? 'off' : formData.waf_mode === 'detection' ? 'log_only' : 'blocking',
    sensitivity: formData.waf_paranoia_level ?? 1,
    score: formData.waf_anomaly_threshold ?? 5,
  }
  const change = (next: Partial<LevelValues> & { follows?: boolean }) =>
    setFormData((prev) => ({
      ...prev,
      ...(next.follows !== undefined && { waf_use_global: next.follows }),
      ...(next.exploits !== undefined && { block_exploits: next.exploits }),
      ...(next.waf !== undefined && { waf_enabled: next.waf !== 'off' }),
      ...(next.waf !== undefined && next.waf !== 'off' && { waf_mode: next.waf === 'blocking' ? 'blocking' as const : 'detection' as const }),
      ...(next.sensitivity !== undefined && { waf_paranoia_level: next.sensitivity }),
      ...(next.score !== undefined && { waf_anomaly_threshold: next.score }),
    }))

  return (
    <Section
      title={
        <span className="inline-flex flex-wrap items-center gap-2">
          {t('kind.attacks')}
          {now && <ProtectionBadge protection={now} />}
        </span>
      }
      description={now?.waf === 'log_only' && counts ? (seen > 0 ? t('pick.seen', { count: seen, formatted: seen.toLocaleString() }) : t('pick.seenNone')) : undefined}
      action={now?.waf === 'log_only' && can('waf:read') && <Link to={`/waf/recorded?host=${hostId}`} className={buttonClasses({ size: 'sm' })}>{t('pick.look')}</Link>}
    >
      <LevelPicker
        values={values}
        onChange={change}
        host={{ id: hostId, follows: formData.waf_use_global ?? false, forAll: overview?.default, streams: formData.proxy_request_buffering === 'off' }}
        now={now}
        details={
          <OptionCheckbox
            id={`${id}exploits`}
            checked={values.exploits}
            onChange={(exploits) => change({ exploits })}
            title={t('proxyHost:form.security.blockExploits')}
            titleExtra={<HelpTip contentKey="help.security.blockExploits" ns="proxyHost" />}
            description={<>{t('proxyHost:form.security.blockExploitsDescription')} <Link to="/waf/exploit-rules" className="font-semibold text-accent hover:underline">{t('proxyHost:form.security.manageRules')}</Link></>}
          />
        }
      />
    </Section>
  )
}
