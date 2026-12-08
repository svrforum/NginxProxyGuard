import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { getHostMaintenance, updateHostMaintenance } from '../../../api/maintenance'
import { usePermissions } from '../../../hooks/usePermissions'
import { Button, Field, Notice, Section, Switch, Textarea } from '../../ui'

/**
 * Maintenance mode (#419). Saved on its own rather than with the form, like the
 * Protection tab: the switch applies as soon as it is flipped, and the page is
 * saved with its own button, so leaving the tab or saving the form never
 * leaves a switch that looked on but was not applied.
 */
export function MaintenanceSection({ hostId }: { hostId?: string }) {
  const { t } = useTranslation('proxyHost')
  const queryClient = useQueryClient()
  const { can } = usePermissions()
  const canWrite = can('proxy:write')

  const { data, isLoading, isError } = useQuery({
    queryKey: ['maintenance', hostId],
    queryFn: () => getHostMaintenance(hostId!),
    enabled: !!hostId,
  })

  const [enabled, setEnabled] = useState(false)
  const [html, setHtml] = useState('')
  const [savedHtml, setSavedHtml] = useState('')
  const [initialized, setInitialized] = useState(false)
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null)

  // Once: a refetch after a save must not overwrite a page being edited.
  useEffect(() => {
    if (!data || initialized) return
    setEnabled(data.enabled)
    setHtml(data.html)
    setSavedHtml(data.html)
    setInitialized(true)
  }, [data, initialized])

  const fail = (err: unknown) =>
    setMessage({ ok: false, text: err instanceof Error ? err.message : t('form.advanced.maintenance.saveError') })
  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: ['maintenance', hostId] })
    queryClient.invalidateQueries({ queryKey: ['proxy-hosts'] })
  }
  const toggle = useMutation({
    mutationFn: (next: boolean) => updateHostMaintenance(hostId!, { enabled: next }),
    onSuccess: (m) => {
      setEnabled(m.enabled)
      setMessage({ ok: true, text: t(m.enabled ? 'form.advanced.maintenance.turnedOn' : 'form.advanced.maintenance.turnedOff') })
      refresh()
    },
    onError: fail,
  })
  const save = useMutation({
    mutationFn: () => updateHostMaintenance(hostId!, { html }),
    onSuccess: (m) => {
      setSavedHtml(m.html)
      setMessage({ ok: true, text: t('form.advanced.maintenance.saved') })
      refresh()
    },
    onError: fail,
  })

  const changed = initialized && html !== savedHtml

  return (
    <Section
      title={t('form.advanced.maintenance.title')}
      description={t('form.advanced.maintenance.description')}
      action={
        hostId && (
          <Switch
            checked={enabled}
            aria-label={t('form.advanced.maintenance.title')}
            title={!canWrite ? t('common:noPermission') : undefined}
            disabled={!canWrite || isLoading || isError || !initialized || toggle.isPending}
            onChange={(next) => {
              setMessage(null)
              toggle.mutate(next)
            }}
          />
        )
      }
    >
      {!hostId ? (
        <p className="text-caption text-fg-subtle">{t('form.advanced.maintenance.createFirst')}</p>
      ) : isError ? (
        <Notice tone="danger" role="alert">{t('form.advanced.maintenance.loadError')}</Notice>
      ) : (
        <>
          <Field label={t('form.advanced.maintenance.htmlLabel')} hint={t('form.advanced.maintenance.htmlHelp')}>
            <Textarea
              value={html}
              disabled={!canWrite}
              onChange={(e) => {
                setHtml(e.target.value)
                setMessage(null)
              }}
              rows={6}
              spellCheck={false}
              placeholder={t('form.advanced.maintenance.htmlPlaceholder')}
              className="font-mono"
            />
          </Field>
          <div className="flex flex-wrap items-center gap-3">
            <Button
              onClick={() => save.mutate()}
              disabled={!canWrite || !changed}
              loading={save.isPending}
            >
              {save.isPending ? t('common:status.saving') : t('form.advanced.maintenance.savePage')}
            </Button>
            {message && (
              <p role="status" className={`text-caption ${message.ok ? 'text-success' : 'text-danger'}`}>
                {message.text}
              </p>
            )}
          </div>
        </>
      )}
    </Section>
  )
}
