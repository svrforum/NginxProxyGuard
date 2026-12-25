import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import { SegmentedControl } from '../../../ui'

/** The numbers behind a level: how much the WAF looks for, and how much it takes to act. */
export interface WAFFieldValues {
  waf_paranoia_level: number
  waf_anomaly_threshold: number
}

interface WAFFieldsProps {
  values: WAFFieldValues
  onChange: (patch: Partial<WAFFieldValues>) => void
}

export function WAFFields({ values, onChange }: WAFFieldsProps) {
  const { t } = useTranslation('proxyHost')
  const fid = useId()

  return (
    <div className="flex flex-col gap-4">
      {/* Paranoia Level */}
      <div className="flex min-w-0 flex-col gap-1.5">
        <span id={`${fid}-paranoia`} className="text-label text-fg-muted">
          {t('form.waf.paranoiaLevel')}
          <span className="ms-2 text-caption font-normal text-fg-subtle">({t('form.waf.paranoiaLevelDescription')})</span>
        </span>
        <SegmentedControl
          block
          aria-labelledby={`${fid}-paranoia`}
          aria-describedby={`${fid}-paranoia-hint`}
          value={String(values.waf_paranoia_level)}
          onChange={(level) => onChange({ waf_paranoia_level: Number(level) })}
          options={[1, 2, 3, 4].map((level) => ({ value: String(level), label: String(level) }))}
        />
        <p id={`${fid}-paranoia-hint`} className="text-caption text-fg-subtle">{t('form.waf.paranoiaHint')}</p>
      </div>

      {/* Anomaly Threshold */}
      <div className="flex min-w-0 flex-col gap-1.5">
        <label htmlFor={`${fid}-anomaly`} className="text-label text-fg-muted">
          {t('form.waf.anomalyThreshold')}
          <span className="ms-2 text-caption font-normal text-fg-subtle">({t('form.waf.anomalyThresholdDescription')})</span>
        </label>
        <div className="grid grid-cols-[minmax(0,1fr)_44px] items-center gap-3.5">
          <input
            id={`${fid}-anomaly`}
            type="range"
            min="1"
            max="20"
            value={values.waf_anomaly_threshold}
            onChange={(e) => onChange({ waf_anomaly_threshold: parseInt(e.target.value) })}
            className="w-full cursor-pointer accent-[var(--bg-accent)] disabled:cursor-not-allowed"
          />
          <output
            htmlFor={`${fid}-anomaly`}
            className="grid h-8 place-content-center rounded-control-sm bg-chip text-[0.9375rem] font-bold text-fg tabular-nums"
          >
            {values.waf_anomaly_threshold}
          </output>
        </div>
        <div className="flex justify-between pe-[58px] text-micro font-normal text-fg-subtle">
          <span>{t('form.waf.thresholdStrict')}</span>
          <span>{t('form.waf.thresholdStandard')}</span>
          <span>{t('form.waf.thresholdLenient')}</span>
        </div>
      </div>
    </div>
  )
}
