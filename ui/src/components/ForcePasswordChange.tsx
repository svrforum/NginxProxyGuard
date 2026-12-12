import { useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { changePassword, logout, User } from '../api/auth'
import { AuthLayout } from './AuthLayout'
import { Button, Field, Input, Notice } from './ui'

interface ForcePasswordChangeProps {
  user: User
  onComplete: () => void
}

/**
 * Shown when an administrator created this account and it has not picked its own
 * password yet (#222).
 *
 * The server blocks every endpoint except this one until the change lands, so
 * without this screen the account would see an app where nothing works. Distinct
 * from InitialSetup, which also forces a username change — right for the seeded
 * admin/admin account, wrong for a name an administrator just chose.
 */
export function ForcePasswordChange({ user, onComplete }: ForcePasswordChangeProps) {
  const { t } = useTranslation(['auth', 'common'])
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [confirm, setConfirm] = useState('')
  const [error, setError] = useState<string | null>(null)
  // The one check made before sending; shown under the confirm field.
  const [mismatch, setMismatch] = useState(false)
  const [saving, setSaving] = useState(false)
  const confirmRef = useRef<HTMLInputElement>(null)

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError(null)
    setMismatch(false)
    if (next !== confirm) {
      setMismatch(true)
      confirmRef.current?.focus()
      return
    }
    setSaving(true)
    try {
      await changePassword({
        current_password: current,
        new_password: next,
        new_password_confirm: confirm,
      })
      onComplete()
    } catch (err) {
      setError(err instanceof Error ? err.message : t('forcePasswordChange.failed'))
    } finally {
      setSaving(false)
    }
  }

  const abandon = async () => {
    await logout()
    window.location.reload()
  }

  return (
    <AuthLayout
      footer={
        <Button variant="ghost" size="sm" onClick={abandon}>
          {t('forcePasswordChange.logout')}
        </Button>
      }
    >
      <div>
        <h2 className="text-title-2 text-fg">{t('forcePasswordChange.title')}</h2>
        <p className="mt-1.5 text-pretty text-fg-muted">{t('forcePasswordChange.message', { username: user.username })}</p>
      </div>

      <form onSubmit={submit} className="flex flex-col gap-4">
        {error && (
          <Notice tone="danger" role="alert">
            {error}
          </Notice>
        )}

        <Field label={t('forcePasswordChange.current')}>
          <Input
            type="password"
            value={current}
            onChange={(e) => setCurrent(e.target.value)}
            autoComplete="current-password"
            required
            autoFocus
          />
        </Field>
        <Field label={t('forcePasswordChange.new')} hint={t('forcePasswordChange.hint')}>
          <Input
            type="password"
            value={next}
            onChange={(e) => setNext(e.target.value)}
            autoComplete="new-password"
            required
          />
        </Field>
        <Field label={t('forcePasswordChange.confirm')} error={mismatch ? t('forcePasswordChange.mismatch') : undefined}>
          <Input
            ref={confirmRef}
            type="password"
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
            autoComplete="new-password"
            required
          />
        </Field>

        <Button type="submit" variant="primary" size="lg" block loading={saving} disabled={!current || !next || !confirm}>
          {saving ? t('common:status.saving') : t('forcePasswordChange.submit')}
        </Button>
      </form>
    </AuthLayout>
  )
}
