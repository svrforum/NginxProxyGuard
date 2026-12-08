import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { HelpTip } from '../../../common/HelpTip'
import { formatHostPort } from '../../../common/hostPort'
import { Button, Chip, Field, IconBox, IconChevronRight, Input, Section, Select } from '../../../ui'
import { DockerContainerSelector } from '../../DockerContainerSelector'
import type { BasicPartProps } from './types'

interface ForwardSectionProps extends BasicPartProps {
  portInput: string
  setPortInput: (value: string) => void
  clearPortError: (field: 'forward_port' | 'stream_listen_port') => void
}

/** Where requests go: scheme, host (or a Docker container) and port, with a preview of the route. */
export function ForwardSection({
  formData,
  setFormData,
  portInput,
  setPortInput,
  errors,
  setErrors,
  clearPortError,
}: ForwardSectionProps) {
  const { t } = useTranslation('proxyHost')
  const fid = useId()
  const [dockerSelectorOpen, setDockerSelectorOpen] = useState(false)
  const isStream = formData.proxy_type === 'stream'

  const handleDockerSelect = (host: string, port: number, containerName: string, containerNetwork: string) => {
    // Store the container NAME + NETWORK as the authoritative target (API
    // re-resolves the name to the IP of the picked network, see Issue #151).
    // Pre-fill forward_host with the resolved IP for display.
    setFormData(prev => ({
      ...prev,
      forward_host: host,
      forward_container_name: containerName,
      forward_container_network: containerNetwork || undefined,
    }))
    setPortInput(port.toString())
  }

  const chip = 'max-w-full truncate rounded-control-sm bg-chip px-2 py-1 font-mono text-[0.8125rem] text-fg'

  return (
    <Section
      title={
        <span className="inline-flex items-center">
          {isStream ? t('form.basic.streamUpstream') : t('form.basic.forwardHost')}
          <HelpTip contentKey="help.forwardHost" />
        </span>
      }
    >
      {!isStream && (
        <p className="flex min-w-0 flex-wrap items-center gap-2 text-sm">
          <code className={chip}>{formData.domain_names[0] || 'your-domain.com'}</code>
          <IconChevronRight size={16} className="text-fg-subtle" />
          <code className={chip}>
            {formData.forward_scheme}://{formatHostPort(formData.forward_host || 'host', portInput || '??')}
          </code>
        </p>
      )}

      <div className="grid grid-cols-12 gap-3">
        {!isStream && (
          <Field
            className="col-span-12 sm:col-span-3"
            label={
              <span className="inline-flex items-center">
                {t('form.basic.forwardScheme')}
                <HelpTip contentKey="help.forwardScheme" />
              </span>
            }
          >
            <Select
              value={formData.forward_scheme}
              onChange={(e) =>
                setFormData((prev) => ({
                  ...prev,
                  forward_scheme: e.target.value as 'http' | 'https',
                }))
              }
            >
              <option value="http">http://</option>
              <option value="https">https://</option>
            </Select>
          </Field>
        )}

        <div className={`flex min-w-0 flex-col gap-1.5 ${isStream ? 'col-span-12 sm:col-span-8' : 'col-span-12 sm:col-span-6'}`}>
          <label htmlFor={`${fid}-forward-host`} className="inline-flex items-center text-label text-fg-muted">
            {isStream ? t('form.basic.backendHost') : t('form.basic.forwardHost')}
            <HelpTip contentKey="help.forwardHost" />
          </label>
          <div className="flex gap-2">
            <Input
              id={`${fid}-forward-host`}
              type="text"
              value={formData.forward_host}
              aria-invalid={!!errors.forward_host}
              aria-describedby={errors.forward_host ? `${fid}-forward-host-err` : undefined}
              onChange={(e) =>
                // Manual edit of the target clears any Docker container binding so
                // it is treated as a plain IP/FQDN target (non-regression). Both
                // the container name and network are cleared together so the
                // reconcile scheduler doesn't try to resolve a partial binding.
                setFormData((prev) => ({
                  ...prev,
                  forward_host: e.target.value,
                  forward_container_name: undefined,
                  forward_container_network: undefined,
                }))
              }
              placeholder={t('form.basic.forwardHostPlaceholder')}
              className="flex-1"
            />
            <Button
              leadingIcon={<IconBox />}
              onClick={() => setDockerSelectorOpen(true)}
              title={t('form.basic.dockerBrowse')}
            >
              {t('form.basic.dockerBrowseShort')}
            </Button>
          </div>
          {errors.forward_host && (
            <p id={`${fid}-forward-host-err`} className="text-caption text-danger">{errors.forward_host}</p>
          )}
          {formData.forward_container_name && (
            <p className="inline-flex items-center gap-1.5 text-caption text-fg-muted">
              <IconBox size={14} />
              {formData.forward_container_network
                ? t('form.basic.dockerContainerTargetWithNetwork', { name: formData.forward_container_name, network: formData.forward_container_network })
                : t('form.basic.dockerContainerTarget', { name: formData.forward_container_name })}
            </p>
          )}
        </div>

        <Field
          className={isStream ? 'col-span-12 sm:col-span-4' : 'col-span-12 sm:col-span-3'}
          htmlFor={`${fid}-forward-port`}
          error={errors.forward_port}
          label={
            <span className="inline-flex items-center">
              {isStream ? t('form.basic.backendPort') : t('form.basic.forwardPort')}
              <HelpTip contentKey="help.forwardPort" />
            </span>
          }
        >
          <Input
            id={`${fid}-forward-port`}
            type="text"
            inputMode="numeric"
            value={portInput}
            onChange={(e) => {
              const value = e.target.value
              if (value === '' || /^\d+$/.test(value)) {
                setPortInput(value)
              }
            }}
            onBlur={() => {
              const port = parseInt(portInput)
              if (portInput && (isNaN(port) || port < 1 || port > 65535)) {
                setErrors(prev => ({ ...prev, forward_port: t('validation.portRange') }))
              } else {
                clearPortError('forward_port')
              }
            }}
            placeholder="80"
            className="text-center font-mono"
          />
        </Field>
      </div>

      <div className="flex flex-wrap items-center gap-2" role="group" aria-labelledby={`${fid}-ports`}>
        <span id={`${fid}-ports`} className="text-caption text-fg-subtle">{t('common:labels.port')}:</span>
        {(isStream ? [22, 25, 3306, 5432, 6379, 27017] : [80, 443, 3000, 8080, 8443]).map(port => (
          <Chip
            key={port}
            selected={portInput === port.toString()}
            onClick={() => setPortInput(port.toString())}
            className="font-mono"
          >
            {port}
          </Chip>
        ))}
      </div>

      <DockerContainerSelector
        isOpen={dockerSelectorOpen}
        onClose={() => setDockerSelectorOpen(false)}
        onSelect={handleDockerSelect}
      />
    </Section>
  )
}
