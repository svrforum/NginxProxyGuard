import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import { SegmentedControl } from '../ui'

export type InheritOverrideValue = 'inherit' | 'override' | 'disable'

interface InheritOverrideControlProps {
  value: InheritOverrideValue
  onChange: (value: InheritOverrideValue) => void
  /**
   * Optional i18n key for a label rendered above the control. May be a
   * cross-namespace key (e.g. "proxyHost:form.security.geoip.inheritLabel").
   */
  labelKey?: string
  /** Accessible name when there is no visible label: the feature's title. */
  label?: string
  /** Stretch to the container width (default). Off where it sits beside a heading. */
  block?: boolean
}

const OPTIONS: InheritOverrideValue[] = ['inherit', 'override', 'disable']

/**
 * Generic 3-way segmented radio for "inherit global default / override with
 * local config / disable entirely" tri-state settings. Intentionally free of
 * any feature-specific text so it can be reused across features — the option
 * labels come from the shared `common:inheritOverride.*` keys.
 */
export function InheritOverrideControl({ value, onChange, labelKey, label, block = true }: InheritOverrideControlProps) {
  const { t } = useTranslation('common')
  const labelId = useId()

  return (
    <div className="flex min-w-0 flex-col gap-1.5">
      {labelKey && (
        <span id={labelId} className="text-label text-fg-muted">
          {t(labelKey)}
        </span>
      )}
      <SegmentedControl
        block={block}
        options={OPTIONS.map((opt) => ({ value: opt, label: t(`inheritOverride.${opt}`) }))}
        value={value}
        onChange={onChange}
        aria-labelledby={labelKey ? labelId : undefined}
        aria-label={labelKey ? undefined : label}
      />
    </div>
  )
}

