import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { ErrorBanner, Notice, PageHeader, Section, Spinner, Switch, cx } from '../ui'
import type { GlobalDefaultFeature } from '../../api/global-defaults-usage'
import { GlobalDefaultUsageCaption } from './GlobalDefaultUsageCaption'
import { SaveBar, type SaveBarProps } from './SaveBar'

export interface GlobalDefaultLayoutProps {
  /** The sidebar name of the page. */
  title: string
  description: string
  /** Which default this page edits: the line under the header counts the hosts it reaches. */
  usage: GlobalDefaultFeature
  loading: boolean
  /** The stored default could not be read: nothing is shown that could be saved over it. */
  loadFailed: boolean
  onRetry: () => void
  /** Shown instead of the form when the default cannot be used yet (GeoIP not set up). */
  unavailable?: ReactNode
  readOnly: boolean
  /** A warning about the whole page, under the title. */
  notice?: ReactNode
  /** The default's own card. */
  card: {
    title?: string
    description?: string
    /** On/off switch of the default. Omitted where the default has none (cloud blocking). */
    enabled?: { checked: boolean; onChange: (checked: boolean) => void }
  }
  /** The fields inside the card. */
  children?: ReactNode
  /** Sections after the card (e.g. priority allow IPs). */
  after?: ReactNode
  info: { title: string; description: string }
  save: Omit<SaveBarProps, 'readOnly'>
}

/**
 * One layout for the six global defaults (WAF, GeoIP, bot filter, rate limit,
 * cloud blocking, security headers): what the default is, its switch and
 * fields, how hosts inherit it, and the save row in the same place on each.
 */
export function GlobalDefaultLayout({
  title,
  description,
  usage,
  loading,
  loadFailed,
  onRetry,
  unavailable,
  readOnly,
  notice,
  card,
  children,
  after,
  info,
  save,
}: GlobalDefaultLayoutProps) {
  const { t } = useTranslation('common')
  const enabled = card.enabled

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-col gap-1.5">
        <PageHeader title={title} description={description} />
        <GlobalDefaultUsageCaption feature={usage} />
      </div>
      {notice}

      {loading ? (
        <Section aria-busy="true">
          <p className="flex items-center gap-2 py-6 text-sm text-fg-subtle">
            <Spinner size={18} />
            {t('status.loading')}
          </p>
        </Section>
      ) : loadFailed ? (
        <ErrorBanner title={t('messages.loadingError')} onRetry={onRetry} />
      ) : unavailable ? (
        unavailable
      ) : (
        // A read-only role sees every value; the fieldset disables each control.
        <fieldset disabled={readOnly} className="m-0 flex min-w-0 flex-col gap-3 border-0 p-0">
          <Section
            level={2}
            title={card.title}
            description={card.description}
            action={
              enabled && (
                <div className="flex items-center gap-3">
                  {/* The state in words next to its switch. */}
                  <span
                    className={cx(
                      'inline-flex items-center gap-1.5 text-[0.8125rem] font-semibold',
                      enabled.checked ? 'text-accent' : 'text-fg-subtle',
                    )}
                  >
                    <span aria-hidden="true" className="size-1.5 rounded-full bg-current" />
                    {enabled.checked ? t('status.on') : t('status.off')}
                  </span>
                  <Switch
                    checked={enabled.checked}
                    onChange={enabled.onChange}
                    aria-label={card.title ?? title}
                    title={readOnly ? t('noPermission') : undefined}
                  />
                </div>
              )
            }
          >
            {children && (card.title ? <div className="border-t border-subtle pt-4">{children}</div> : children)}
          </Section>
          {after}
        </fieldset>
      )}

      <Notice tone="info">
        <p className="font-semibold">{info.title}</p>
        <p className="mt-0.5">{info.description}</p>
      </Notice>

      {!loading && !loadFailed && !unavailable && <SaveBar {...save} readOnly={readOnly} />}
    </div>
  )
}
