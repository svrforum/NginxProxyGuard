import { useCallback } from 'react'
import { useTranslation } from 'react-i18next'
import { useConfirm } from '../ui/useConfirm'

/** Asks whether to leave without saving; true means leave. */
export function useLeaveConfirm(): () => Promise<boolean> {
  const { t } = useTranslation('common')
  const confirm = useConfirm()
  return useCallback(
    () =>
      confirm({
        title: t('leave.title'),
        description: t('leave.description'),
        confirmLabel: t('leave.confirm'),
        cancelLabel: t('leave.stay'),
        tone: 'danger',
      }),
    [confirm, t],
  )
}
