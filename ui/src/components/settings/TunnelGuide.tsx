import { useTranslation } from 'react-i18next'
import { Card, IconChevronDown, Notice } from '../ui'

/** The five setup steps at Cloudflare, folded away until asked for. */
export function TunnelGuide({ originUrl, originUrlHttp }: { originUrl: string; originUrlHttp: string }) {
  const { t } = useTranslation('settings')
  return (
    <Card padding="none">
      <details className="group">
        <summary className="flex cursor-pointer list-none items-center justify-between gap-3 rounded-card px-6 py-4 text-[0.9375rem] font-semibold text-fg hover:bg-hover [&::-webkit-details-marker]:hidden">
          {t('cloudflareTunnel.guide.title')}
          <IconChevronDown aria-hidden="true" className="size-5 shrink-0 text-fg-subtle transition-transform duration-150 group-open:rotate-180" />
        </summary>
        <ol className="flex flex-col gap-4 border-t border-subtle px-6 py-5">
          {([1, 2, 3, 4, 5] as const).map((n) => (
            <li key={n} className="flex gap-3">
              <span className="mt-0.5 inline-flex size-6 shrink-0 items-center justify-center rounded-full bg-accent-subtle text-caption font-bold text-accent">
                {n}
              </span>
              <div className="flex min-w-0 flex-col gap-2 text-sm text-fg-muted">
                <p className="[overflow-wrap:anywhere]">{t(`cloudflareTunnel.guide.step${n}`, { originUrl })}</p>
                {n === 4 && (
                  <>
                    <Notice tone="warning">{t('cloudflareTunnel.guide.redirectLoopWarning', { originUrl })}</Notice>
                    <Notice tone="warning">{t('cloudflareTunnel.guide.wildcardPriorityWarning')}</Notice>
                    <Notice>{t('cloudflareTunnel.guide.httpOnlyNote', { originUrlHttp })}</Notice>
                  </>
                )}
              </div>
            </li>
          ))}
        </ol>
      </details>
    </Card>
  )
}
