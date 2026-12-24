import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { getHostMonitor, setHostAlerts } from '../../../api/host-monitor'
import { usePermissions } from '../../../hooks/usePermissions'
import { DATE, HOUR_MINUTE, formatDateTime } from '../../../utils/dateTime'
import { Notice, Section, Switch } from '../../ui'

/**
 * Whether the host is watched for outages. Applied at once rather than with the
 * form, like maintenance mode next to it.
 */
export function MonitorSection({ hostId, isStream = false }: { hostId: string; isStream?: boolean }) {
  const { t, i18n } = useTranslation(['proxyHost', 'common'])
  const queryClient = useQueryClient()
  const canWrite = usePermissions().can('proxy:write')
  const { data, isError } = useQuery({ queryKey: ['host-monitor', hostId], queryFn: () => getHostMonitor(hostId) })
  const toggle = useMutation({
    mutationFn: (alerts: boolean) => setHostAlerts(hostId, alerts),
    onSuccess: (monitor) => {
      queryClient.setQueryData(['host-monitor', hostId], monitor)
      void queryClient.invalidateQueries({ queryKey: ['attention'] })
    },
  })

  return (
    <Section
      title={t('form.advanced.monitor.title')}
      description={t(isStream ? 'form.advanced.monitor.descriptionTcp' : 'form.advanced.monitor.description')}
      action={
        <Switch
          checked={data?.alerts ?? !isStream}
          aria-label={t('form.advanced.monitor.title')}
          title={!canWrite ? t('common:noPermission') : undefined}
          disabled={!canWrite || !data || toggle.isPending}
          onChange={(next) => toggle.mutate(next)}
        />
      }
    >
      {isError && <Notice tone="danger" role="alert">{t('form.advanced.monitor.loadError')}</Notice>}
      {toggle.error && <Notice tone="danger" role="alert">{toggle.error.message}</Notice>}
      {data?.alerts && data.down && data.since && (
        <Notice tone="danger" role="status">
          {t('form.advanced.monitor.down', { time: formatDateTime(data.since, { ...DATE, ...HOUR_MINUTE }, i18n.language) })}
        </Notice>
      )}
    </Section>
  )
}
