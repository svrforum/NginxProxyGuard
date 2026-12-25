import { useId, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import type { HostProtection } from '../../types/protection'
import { WAFFields } from '../proxy-host/tabs/security/WAFFields'
import { Button, IconChevronDown, Notice, RadioCard, SegmentedControl, buttonClasses, cx } from '../ui'
import { LEVELS, levelOf, valuesOf, type LevelValues, type NamedLevel } from './levels'
import { protectionText } from './protectionText'

export interface LevelPickerProps {
  values: LevelValues
  onChange: (next: Partial<LevelValues> & { follows?: boolean }) => void
  /** For one host: whether it follows the default for all hosts, and what that is. */
  host?: { id: string; follows: boolean; forAll?: HostProtection; streams?: boolean }
  /** What nginx runs now; a change is measured against it. */
  now?: HostProtection
  /** More to set beside the values of the WAF. */
  details?: ReactNode
}

/**
 * The level of attack protection as a choice, and the values behind it one
 * step further. It only edits: the form it is on saves.
 */
export function LevelPicker({ values, onChange, host, now, details }: LevelPickerProps) {
  const { t } = useTranslation(['protection', 'common'])
  const id = useId()
  const level = levelOf(values)
  const choice = host?.follows ? 'default' : level
  const [open, setOpen] = useState(choice === 'custom')
  const names = (Object.keys(LEVELS) as NamedLevel[]).filter((name) => host || name !== 'off')
  const next = host?.follows ? host.forAll?.waf : values.waf
  const own = !host?.follows && values.waf !== 'off'
  // A role that may not read the default does not know what comes; and a host
  // that follows it now and goes on doing so changes nothing.
  const changes = next !== undefined && !(host?.follows && now?.source === 'default')
  const says = host ? 'noteOne' : 'noteAll'

  return (
    <div className="flex flex-col gap-4">
      <div role="radiogroup" aria-label={t('kind.attacks')} className="flex flex-col gap-2">
        {host && (
          <RadioCard
            name={`${id}level`}
            checked={choice === 'default'}
            onChange={() => onChange({ follows: true })}
            title={t('change.default')}
            description={host.forAll && t('change.defaultNow', { value: protectionText(t, { ...host.forAll, block_exploits: true }) })}
          />
        )}
        {names.map((name) => (
          <RadioCard
            key={name}
            name={`${id}level`}
            checked={choice === name}
            onChange={() => onChange({ follows: false, ...valuesOf(name, now) })}
            title={
              <span className="inline-flex flex-wrap items-baseline gap-x-2">
                {t(`level.${name}.name`)}
                {name === 'normal' && <span className="text-caption font-medium text-accent">{t('change.recommended')}</span>}
              </span>
            }
            description={t(`level.${name}.description`)}
          />
        ))}
        {choice === 'custom' && <RadioCard name={`${id}level`} checked readOnly title={t('level.custom.name')} description={t('level.custom.description')} />}
      </div>

      {own && (
        <div className="flex flex-col gap-1.5">
          <SegmentedControl
            aria-label={t('change.waf')}
            options={[{ value: 'log_only', label: t('change.logFirst') }, { value: 'blocking', label: t('change.blockNow') }]}
            value={values.waf === 'blocking' ? 'blocking' : 'log_only'}
            onChange={(waf) => onChange({ waf })}
          />
          <p className="text-caption text-fg-subtle">{t(values.waf === 'blocking' ? 'change.blockNowHint' : 'change.logFirstHint')}</p>
        </div>
      )}

      <div aria-live="polite" className="flex flex-col gap-2 empty:hidden">
        {changes && now?.waf === 'blocking' && next !== 'blocking' && <Notice tone="warning">{t(`${says}.stops_blocking`)}</Notice>}
        {changes && now?.waf === 'off' && next === 'blocking' && <Notice tone="warning">{t(`${says}.blocks_unseen`)}</Notice>}
        {changes && now?.waf === 'log_only' && next === 'blocking' && (
          <Notice tone="info" action={<Link to={host ? `/waf/recorded?host=${host.id}` : '/waf/recorded'} className={buttonClasses({ size: 'sm' })}>{t('pick.look')}</Link>}>
            {t('pick.lookFirst')}
          </Notice>
        )}
        {now?.block_exploits && !values.exploits && <Notice tone="warning">{t('noteOne.exploits_off')}</Notice>}
        {changes && host?.streams && now?.waf === 'off' && next !== 'off' && <Notice tone="warning">{t('noteOne.holds_uploads')}</Notice>}
      </div>

      {(own || details) && (
        <div className="flex flex-col gap-4 border-t border-subtle pt-3">
          <Button
            variant="ghost"
            size="sm"
            aria-expanded={open}
            onClick={() => setOpen(!open)}
            trailingIcon={<IconChevronDown className={cx('transition-transform', open && 'rotate-180')} />}
            className="-ms-2 w-fit"
          >
            {t('pick.details')}
          </Button>
          {open && (
            <>
              {details}
              {own && (
                <>
                  <WAFFields
                    values={{ waf_paranoia_level: values.sensitivity, waf_anomaly_threshold: values.score }}
                    onChange={(p) => onChange({ sensitivity: p.waf_paranoia_level ?? values.sensitivity, score: p.waf_anomaly_threshold ?? values.score })}
                  />
                  <p className="text-caption text-fg-subtle">{t('pick.memory')}</p>
                </>
              )}
            </>
          )}
        </div>
      )}
    </div>
  )
}
