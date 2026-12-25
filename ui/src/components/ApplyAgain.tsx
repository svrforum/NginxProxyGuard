import { useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { apiPost } from '../api/client'
import { usePermissions } from '../hooks/usePermissions'
import { SyncProgressModal, type SyncAllResult } from './SyncProgressModal'
import { IconButton, IconRefresh } from './ui'

/** Writes every host's configuration again and shows how it went, for the day nginx and the panel do not agree. */
export function ApplyAgain() {
  const { t } = useTranslation('common')
  const { can } = usePermissions()
  const queryClient = useQueryClient()
  const allowed = can('proxy:write')
  const [open, setOpen] = useState(false)
  const [running, setRunning] = useState(false)
  const [result, setResult] = useState<SyncAllResult | null>(null)

  const apply = async () => {
    setOpen(true)
    setResult(null)
    setRunning(true)
    try {
      const hosts = await apiPost<SyncAllResult>('/api/v1/proxy-hosts/sync')
      // The answer above already says whether nginx took the files.
      await apiPost('/api/v1/redirect-hosts/sync').catch((error) => console.error('Redirect hosts sync failed:', error))
      setResult(hosts)
    } catch (error) {
      const { message, details } = error as { message: string; details?: string }
      setResult({ total_hosts: 0, success_count: 0, failed_count: 1, hosts: [], test_success: false, test_error: details || message, reload_success: false })
    } finally {
      setRunning(false)
      void queryClient.invalidateQueries({ queryKey: ['proxy-hosts'] })
    }
  }

  return (
    <>
      <IconButton
        icon={<IconRefresh />}
        loading={running}
        onClick={() => void apply()}
        disabled={!allowed}
        aria-label={t('actions.syncAll')}
        title={allowed ? t('actions.syncAll') : t('noPermission')}
      />
      <SyncProgressModal isOpen={open} isLoading={running} result={result} onClose={() => setOpen(false)} />
    </>
  )
}
