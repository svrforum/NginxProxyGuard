import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import { Notice, RadioCard, SegmentedControl } from '../../../ui'

// The WAF tuning fields shared by the per-host override (WAFSettings) and the
// global default manager (#198 slice 6). waf_enabled / waf_use_global are the
// caller's tri-state concern; this component only edits mode/paranoia/threshold.
export interface WAFFieldValues {
  waf_mode: string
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

  const paranoiaLabels: Record<number, string> = {
    1: t('form.waf.paranoiaLabels.standard'),
    2: t('form.waf.paranoiaLabels.medium'),
    3: t('form.waf.paranoiaLabels.high'),
    4: t('form.waf.paranoiaLabels.max'),
  }

  return (
    <div className="flex flex-col gap-4">
      {/* Memory Recommendation Warning */}
      <Notice tone="warning">
        <p className="font-semibold">{t('form.waf.memoryWarningTitle')}</p>
        <p className="mt-0.5 text-caption">{t('form.waf.memoryWarningDescription')}</p>
      </Notice>

      <div className="flex min-w-0 flex-col gap-1.5">
        <span id={`${fid}-mode`} className="text-label text-fg-muted">{t('form.waf.mode')}</span>
        {/* RadioCard keeps `relative` on its label: clicking a choice used to
            focus a far-off sr-only radio and scroll the dialog out of view (#410). */}
        <div role="radiogroup" aria-labelledby={`${fid}-mode`} className="grid grid-cols-2 gap-2.5">
          <RadioCard
            name="waf_mode"
            value="blocking"
            checked={values.waf_mode === 'blocking'}
            onChange={() => onChange({ waf_mode: 'blocking' })}
            title={t('form.waf.modeBlocking')}
            description={t('form.waf.modeBlockingDescription')}
          />
          <RadioCard
            name="waf_mode"
            value="detection"
            checked={values.waf_mode === 'detection'}
            onChange={() => onChange({ waf_mode: 'detection' })}
            title={t('form.waf.modeDetection')}
            description={t('form.waf.modeDetectionDescription')}
          />
        </div>
      </div>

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
          options={[1, 2, 3, 4].map((level) => ({
            value: String(level),
            label: (
              <>
                <span className="font-bold">PL{level}</span> {paranoiaLabels[level]}
              </>
            ),
          }))}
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
