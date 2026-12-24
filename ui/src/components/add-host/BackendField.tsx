import { useState, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { Button, Field, IconBox, Input } from '../ui'
import { DockerContainerSelector } from '../proxy-host/DockerContainerSelector'
import { backendCheckQuery, type ContainerTarget } from './backendTarget'

interface BackendFieldProps {
  value: string
  onChange: (value: string) => void
  onBlur: () => void
  container: ContainerTarget | null
  onContainer: (container: ContainerTarget, port: number) => void
  /** What to try, once it can be read and has settled; empty for nothing. */
  tryAddress: string
  error?: ReactNode
  id: string
}

/** Where the site's requests go, in one field, and whether something answers there. */
export function BackendField({ value, onChange, onBlur, container, onContainer, tryAddress, error, id }: BackendFieldProps) {
  const { t } = useTranslation('proxyHost')
  const [picking, setPicking] = useState(false)
  const { data, isFetching } = useQuery({ ...backendCheckQuery(tryAddress), enabled: !!tryAddress })

  const answer = !tryAddress || !data ? (isFetching ? t('add.backend.checking') : '') :
    data.answers ? t(data.scheme === 'https' && !value.startsWith('https') ? 'add.backend.answersHttps' : 'add.backend.answers') : t('add.backend.silent')

  return (
    <>
      <Field
        label={t('add.backend.label')}
        error={error}
        hint={
          <>
            {container && <span className="block">{t('add.backend.container', { name: container.name })}</span>}
            <span aria-live="polite" className={data?.answers ? 'text-success' : undefined}>
              {answer || (!container && t('add.backend.hint'))}
            </span>
          </>
        }
      >
        {(control) => (
          <div className="flex gap-2">
            <Input
              {...control}
              id={id}
              value={value}
              onChange={(e) => onChange(e.target.value)}
              onBlur={onBlur}
              placeholder="192.168.0.10:3000"
              autoCapitalize="none"
              autoCorrect="off"
              autoComplete="off"
              spellCheck={false}
              inputMode="url"
              className="min-w-0 flex-1"
            />
            <Button leadingIcon={<IconBox />} onClick={() => setPicking(true)}>Docker</Button>
          </div>
        )}
      </Field>
      <DockerContainerSelector
        isOpen={picking}
        onClose={() => setPicking(false)}
        onSelect={(ip, port, name, network) => onContainer({ name, network, ip }, port)}
      />
    </>
  )
}
