import { useTranslation } from 'react-i18next'
import { Button, IconAlert, IconButton, IconCheckCircle, IconX, cx } from '../ui'
import type { SaveFeedback } from './useSaveFeedback'
import { UnsavedGuard } from '../shell/UnsavedGuard'

export interface SaveBarProps {
  dirty: boolean
  saving: boolean
  readOnly: boolean
  onSave: () => void
  onDiscard: () => void
  /** "저장되지 않은 변경사항이 있습니다" in the page's own words. */
  unsavedText: string
  /** Why Save is held back (an invalid entry), shown under the status line. */
  blockedReason?: string | null
  feedback: SaveFeedback | null
  onDismissFeedback: () => void
  /** The page's own Save label, where it has one ("변경사항 저장"). */
  saveLabel?: string
}

/**
 * The save row of a settings page. It appears at the end of the page with the
 * first change and sticks to the bottom of the window, so Save is in the same
 * place however long the form is and showing it never moves the fields above.
 * A read-only role sees it with Save disabled and the reason.
 */
export function SaveBar({
  dirty,
  saving,
  readOnly,
  onSave,
  onDiscard,
  unsavedText,
  blockedReason,
  feedback,
  onDismissFeedback,
  saveLabel,
}: SaveBarProps) {
  const { t } = useTranslation('common')

  // Nothing to save and nothing to report: no empty bar under the page.
  if (!dirty && !feedback && !readOnly) return null

  return (
    <div className="surface sticky bottom-4 z-10 flex flex-wrap items-center justify-end gap-x-3 gap-y-2 rounded-section border border-transparent bg-surface px-5 py-3 shadow-raised">
      <UnsavedGuard when={dirty && !readOnly} />
      <div role="status" className="me-auto flex min-w-0 flex-1 basis-56 items-start gap-2 text-sm">
        {feedback ? (
          <>
            <span aria-hidden="true" className={cx('mt-0.5 inline-flex shrink-0', feedback.tone === 'success' ? 'text-success' : 'text-danger')}>
              {feedback.tone === 'success' ? <IconCheckCircle size={16} /> : <IconAlert size={16} />}
            </span>
            <div className="min-w-0 flex-1">
              <p className={cx('font-semibold', feedback.tone === 'success' ? 'text-success' : 'text-danger')}>{feedback.title}</p>
              {feedback.detail && <p className="mt-0.5 text-caption break-all text-fg-muted">{feedback.detail}</p>}
            </div>
            {feedback.tone === 'danger' && (
              <IconButton
                variant="ghost"
                size="sm"
                icon={<IconX />}
                aria-label={t('buttons.close')}
                title={t('buttons.close')}
                onClick={onDismissFeedback}
              />
            )}
          </>
        ) : readOnly ? (
          <p className="text-fg-subtle">{t('noPermission')}</p>
        ) : dirty ? (
          <div className="min-w-0">
            <p className="flex items-center gap-1.5 font-semibold text-fg">
              <span aria-hidden="true" className="size-1.5 shrink-0 rounded-full bg-warning" />
              {unsavedText}
            </p>
            {blockedReason && <p className="mt-0.5 text-caption text-danger">{blockedReason}</p>}
          </div>
        ) : null}
      </div>
      <div className="flex items-center gap-2">
        {dirty && (
          <Button onClick={onDiscard} disabled={saving}>
            {t('buttons.discard')}
          </Button>
        )}
        <Button
          variant="primary"
          onClick={onSave}
          loading={saving}
          disabled={readOnly || !dirty || !!blockedReason}
          title={readOnly ? t('noPermission') : undefined}
        >
          {saveLabel ?? t('buttons.save')}
        </Button>
      </div>
    </div>
  )
}
