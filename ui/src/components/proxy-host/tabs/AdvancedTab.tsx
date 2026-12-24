import { useId } from 'react'
import type { CreateProxyHostRequest } from '../../../types/proxy-host'
import { useTranslation } from 'react-i18next'
import { HelpTip } from '../../common/HelpTip'
import { MaintenanceSection } from './MaintenanceSection'
import { MonitorSection } from './MonitorSection'
import { Field, Section, Textarea } from '../../ui'

interface AdvancedTabProps {
  formData: CreateProxyHostRequest
  setFormData: React.Dispatch<React.SetStateAction<CreateProxyHostRequest>>
  /** The saved host, for maintenance mode; undefined while creating one. */
  hostId?: string
  isStream?: boolean
}

export function AdvancedTabContent({ formData, setFormData, hostId, isStream }: AdvancedTabProps) {
  const { t } = useTranslation('proxyHost')
  const fid = useId()

  return (
    <>
      {!isStream && <MaintenanceSection hostId={hostId} />}
      {/* UDP has no connection to try. */}
      {hostId && !(isStream && formData.stream_protocol === 'udp') && <MonitorSection hostId={hostId} isStream={isStream} />}
      <Section>
        <Field
          htmlFor={`${fid}-config`}
          label={
            <span className="inline-flex items-center">
              {t('form.advanced.config.title')}
              <HelpTip contentKey="help.advanced.customConfig" />
            </span>
          }
          hint={t('form.advanced.config.description')}
        >
          <Textarea
            id={`${fid}-config`}
            value={formData.advanced_config}
            onChange={(e) =>
              setFormData((prev) => ({ ...prev, advanced_config: e.target.value }))
            }
            rows={10}
            spellCheck={false}
            className="font-mono"
            placeholder={t(isStream ? 'form.advanced.config.placeholderStream' : 'form.advanced.config.placeholder')}
          />
        </Field>
      </Section>
    </>
  )
}
