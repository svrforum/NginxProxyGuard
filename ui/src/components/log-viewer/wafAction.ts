import type { TFunction } from 'i18next'
import type { Log } from '../../types/log'
import type { BadgeTone } from '../ui'

/** What became of a request a WAF rule matched. */
export function wafAction(log: Pick<Log, 'action_taken'>, t: TFunction<'logs'>): { tone: BadgeTone; label: string } {
  switch (log.action_taken) {
    case 'excluded':
      return { tone: 'neutral', label: t('table.logType.pass') }
    case 'blocked':
      return { tone: 'danger', label: t('table.logType.blocked') }
    case 'would_block':
      return { tone: 'warning', label: t('table.logType.wouldBlock') }
    case undefined:
    case '':
    case 'logged':
      return { tone: 'warning', label: t('table.logType.logged') }
    default:
      return { tone: 'warning', label: log.action_taken }
  }
}
