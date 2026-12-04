import { useEffect, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { getHostMaintenance, updateHostMaintenance } from '../../../api/maintenance'
import { usePermissions } from '../../../hooks/usePermissions'

/**
 * Maintenance mode (#419). Saved on its own rather than with the form, like the
 * Protection tab: the switch applies as soon as it is flipped, and the page is
 * saved with its own button, so leaving the tab or saving the form never
 * leaves a switch that looked on but was not applied.
 */
export function MaintenanceSection({ hostId }: { hostId?: string }) {
  const { t } = useTranslation('proxyHost')
  const fid = useId()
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
    <section className="bg-slate-50 dark:bg-slate-800/50 rounded-lg p-4" aria-labelledby={`${fid}-title`}>
      <div className="flex items-start justify-between gap-4">
        <div>
          <h3 id={`${fid}-title`} className="text-sm font-medium text-slate-700 dark:text-slate-300">
            {t('form.advanced.maintenance.title')}
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">{t('form.advanced.maintenance.description')}</p>
        </div>
        {hostId && (
          <button
            type="button"
            role="switch"
            aria-checked={enabled}
            aria-label={t('form.advanced.maintenance.title')}
            disabled={!canWrite || isLoading || isError || !initialized || toggle.isPending}
            onClick={() => {
              setMessage(null)
              toggle.mutate(!enabled)
            }}
            className={`relative w-12 h-6 rounded-full transition-colors flex-shrink-0 disabled:opacity-50 ${enabled ? 'bg-amber-600' : 'bg-slate-300 dark:bg-slate-600'}`}
          >
            <span className={`absolute top-0.5 left-0.5 w-5 h-5 bg-white rounded-full transition-transform ${enabled ? 'translate-x-6' : ''}`} />
          </button>
        )}
      </div>

      {!hostId ? (
        <p className="mt-3 text-xs text-slate-500 dark:text-slate-400">{t('form.advanced.maintenance.createFirst')}</p>
      ) : isError ? (
        <p className="mt-3 text-xs text-red-600 dark:text-red-400">{t('form.advanced.maintenance.loadError')}</p>
      ) : (
        <>
          <label htmlFor={`${fid}-html`} className="block text-xs font-medium text-slate-700 dark:text-slate-300 mt-4 mb-1">
            {t('form.advanced.maintenance.htmlLabel')}
          </label>
          <textarea
            id={`${fid}-html`}
            value={html}
            disabled={!canWrite}
            onChange={(e) => {
              setHtml(e.target.value)
              setMessage(null)
            }}
            rows={6}
            aria-describedby={`${fid}-html-help`}
            placeholder={t('form.advanced.maintenance.htmlPlaceholder')}
            className="w-full rounded-lg border border-slate-300 dark:border-slate-600 px-3 py-2 text-sm font-mono focus:outline-none focus:ring-2 focus:ring-primary-500 bg-white dark:bg-slate-700 dark:text-white dark:placeholder-slate-400"
          />
          <p id={`${fid}-html-help`} className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            {t('form.advanced.maintenance.htmlHelp')}
          </p>
          <div className="mt-3 flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={() => save.mutate()}
              disabled={!canWrite || !changed || save.isPending}
              className="px-4 py-2 rounded-lg text-sm font-medium text-white bg-amber-700 hover:bg-amber-800 disabled:opacity-50 transition-colors"
            >
              {save.isPending ? t('common:status.saving') : t('form.advanced.maintenance.savePage')}
            </button>
            {message && (
              <p role="status" className={`text-xs ${message.ok ? 'text-green-700 dark:text-green-400' : 'text-red-600 dark:text-red-400'}`}>
                {message.text}
              </p>
            )}
          </div>
        </>
      )}
    </section>
  )
}
