import { useTranslation } from 'react-i18next'
import { Notice } from '../ui'
import type { TabType } from './types'

/** Which guide and which tab fit the nginx error text the last sync stored for the host. */
function guideFor(configError: string): { guideKey: string; targetTab: TabType | null } {
  const err = configError.toLowerCase()
  if (err.includes('ssl_certificate') || err.includes('ssl_cert') || err.includes('fullchain.pem') || err.includes('privkey.pem') || err.includes('certificate')) {
    return { guideKey: 'form.configError.guides.ssl', targetTab: 'ssl' }
  }
  if (err.includes('unknown directive') || err.includes('invalid number of arguments') || err.includes('directive is not allowed') || err.includes('unexpected "}"') || err.includes('unexpected end of file')) {
    return { guideKey: 'form.configError.guides.advanced', targetTab: 'advanced' }
  }
  if (err.includes('waf') || err.includes('modsec') || err.includes('modsecurity')) {
    return { guideKey: 'form.configError.guides.waf', targetTab: 'security' }
  }
  if (err.includes('upstream') || err.includes('proxy_pass') || err.includes('host not found') || err.includes('could not be resolved')) {
    return { guideKey: 'form.configError.guides.upstream', targetTab: 'basic' }
  }
  if (err.includes('limit_req') || err.includes('rate_limit') || err.includes('limit_req_zone')) {
    return { guideKey: 'form.configError.guides.rateLimit', targetTab: 'security' }
  }
  if (err.includes('access') || err.includes('deny') || err.includes('allow')) {
    return { guideKey: 'form.configError.guides.accessList', targetTab: 'protection' }
  }
  return { guideKey: 'form.configError.guides.general', targetTab: null }
}

/** The host's last config error, a hint at the cause, and a button to the tab that fixes it. */
export function ConfigErrorNotice({ configError, onGoToTab }: { configError: string; onGoToTab: (tab: TabType) => void }) {
  const { t } = useTranslation('proxyHost')
  const { guideKey, targetTab } = guideFor(configError)

  return (
    <Notice tone="danger">
      <h4 className="font-semibold">{t('form.configError.title')}</h4>
      <p className="mt-1 font-mono text-caption break-all">{configError}</p>
      <div className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-1 text-caption">
        <p>{t(guideKey)}</p>
        {targetTab && (
          <button
            type="button"
            onClick={() => onGoToTab(targetTab)}
            className="font-semibold underline underline-offset-2 hover:no-underline"
          >
            {t('form.configError.goToTab', { tab: t(`form.tabs.${targetTab}`) })}
          </button>
        )}
      </div>
    </Notice>
  )
}
