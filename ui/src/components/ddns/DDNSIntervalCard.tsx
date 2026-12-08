import { useEffect, useId, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { getSystemSettings, updateSystemSettings } from '../../api/settings'
import { usePermissions } from '../../hooks/usePermissions'
import { Button, Card, IconCheck, Input } from '../ui'

// DDNS check interval (a system setting): how often the scheduler looks at
// the public IP. Reading it needs settings:read, so a role without it (the
// read-only viewer) gets no card instead of a 403; without settings:write the
// value shows but cannot be saved.
export function DDNSIntervalCard() {
  const { t } = useTranslation(['ddns', 'common'])
  const queryClient = useQueryClient()
  const { can, isLoading: permissionsLoading } = usePermissions()
  const canRead = !permissionsLoading && can('settings:read')
  const canWrite = can('settings:write')
  const inputId = useId()
  const descId = useId()

  const { data: systemSettings } = useQuery({
    queryKey: ['system-settings'],
    queryFn: getSystemSettings,
    enabled: canRead,
  })
  const [intervalInput, setIntervalInput] = useState('')
  const [intervalSaved, setIntervalSaved] = useState(false)

  useEffect(() => {
    if (systemSettings?.ddns_check_interval_minutes != null) {
      setIntervalInput(String(systemSettings.ddns_check_interval_minutes))
    }
  }, [systemSettings?.ddns_check_interval_minutes])

  const intervalMutation = useMutation({
    mutationFn: (minutes: number) => updateSystemSettings({ ddns_check_interval_minutes: minutes }),
    onSuccess: () => {
      setIntervalSaved(true)
      setTimeout(() => setIntervalSaved(false), 2000)
      queryClient.invalidateQueries({ queryKey: ['system-settings'] })
    },
  })

  if (!canRead) return null

  const handleSaveInterval = () => {
    const minutes = Math.max(1, parseInt(intervalInput, 10) || 1)
    setIntervalInput(String(minutes))
    intervalMutation.mutate(minutes)
  }

  return (
    <Card padding="md" className="flex flex-col gap-3">
      <div>
        <label htmlFor={inputId} className="text-label text-fg">
          {t('checkIntervalMinutes')}
        </label>
        <p id={descId} className="mt-0.5 text-caption text-fg-subtle">
          {t('checkIntervalDesc')}
        </p>
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <div className="w-32">
          <Input
            id={inputId}
            type="number"
            min={1}
            value={intervalInput}
            onChange={(e) => setIntervalInput(e.target.value)}
            aria-describedby={descId}
            disabled={!canWrite}
            className="tabular-nums"
          />
        </div>
        <Button
          variant="primary"
          onClick={handleSaveInterval}
          loading={intervalMutation.isPending}
          disabled={!canWrite}
          title={canWrite ? undefined : t('common:noPermission')}
        >
          {t('save')}
        </Button>
        {intervalSaved && (
          <span role="status" className="inline-flex items-center gap-1 text-sm font-medium text-success">
            <IconCheck size={16} />
            {t('checkIntervalSaved')}
          </span>
        )}
      </div>
      {/* A save that fails used to say nothing. */}
      {intervalMutation.error && (
        <p role="alert" className="text-caption break-words text-danger">
          {t('common:messages.saveFailed')}: {intervalMutation.error.message}
        </p>
      )}
    </Card>
  )
}
