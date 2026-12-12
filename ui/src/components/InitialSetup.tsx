import { useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { changeCredentials, User } from '../api/auth'
import { LanguageSwitcher } from './LanguageSwitcher'
import { AuthLayout } from './AuthLayout'
import { Button, Field, Input, Notice } from './ui'

interface InitialSetupProps {
  user: User
  onComplete: () => void
}

type SetupField = 'newUsername' | 'newPassword' | 'confirmPassword'

export function InitialSetup({ user, onComplete }: InitialSetupProps) {
  const { t } = useTranslation(['auth', 'common'])
  const [currentPassword, setCurrentPassword] = useState('')
  const [newUsername, setNewUsername] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [newEmail, setNewEmail] = useState('')
  const [error, setError] = useState('')
  // A check that fails before the request is shown under the field it is about.
  const [fieldError, setFieldError] = useState<{ field: SetupField; message: string } | null>(null)
  const [loading, setLoading] = useState(false)
  const inputs = useRef<Partial<Record<SetupField, HTMLInputElement | null>>>({})

  const fail = (field: SetupField, message: string) => {
    setFieldError({ field, message })
    inputs.current[field]?.focus()
  }
  const errorFor = (field: SetupField) => (fieldError?.field === field ? fieldError.message : undefined)

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setFieldError(null)

    // Validation
    if (newUsername.length < 3) {
      fail('newUsername', t('initialSetup.usernameMinLength'))
      return
    }

    if (newPassword.length < 10) {
      fail('newPassword', t('initialSetup.passwordMinLength'))
      return
    }

    if (newPassword !== confirmPassword) {
      fail('confirmPassword', t('initialSetup.passwordMismatch'))
      return
    }

    // Check if username is same as default
    if (newUsername.toLowerCase() === 'admin') {
      fail('newUsername', t('initialSetup.changeDefaultUsername'))
      return
    }

    setLoading(true)

    try {
      await changeCredentials({
        current_password: currentPassword,
        new_username: newUsername,
        new_password: newPassword,
        new_password_confirm: confirmPassword,
        new_email: newEmail.trim() || undefined
      })
      onComplete()
    } catch (err) {
      setError(err instanceof Error ? err.message : t('errors.failedToChangeCredentials'))
    } finally {
      setLoading(false)
    }
  }

  return (
    <AuthLayout
      title={t('initialSetup.title')}
      subtitle={t('initialSetup.subtitle')}
      footer={
        <>
          <span>{t('initialSetup.footer')}</span>
          <LanguageSwitcher variant="dropdown" className="w-32" />
        </>
      }
    >
      <Notice tone="warning">
        <p className="font-semibold">{t('initialSetup.securityNotice')}</p>
        <p className="mt-0.5">
          {t('initialSetup.loggedInAs', { username: user.username }).split('<code>').map((part, i) =>
            i === 0 ? part : (
              <span key={i}>
                <code className="font-mono font-semibold">{part.split('</code>')[0]}</code>
                {part.split('</code>')[1]}
              </span>
            )
          )}
        </p>
      </Notice>

      <form onSubmit={handleSubmit} className="flex flex-col gap-5">
        {error && (
          <Notice tone="danger" role="alert">
            {error}
          </Notice>
        )}

        <Field label={t('initialSetup.currentPassword')} hint={t('initialSetup.defaultPasswordHint')}>
          <Input
            type="password"
            id="currentPassword"
            autoComplete="current-password"
            value={currentPassword}
            onChange={(e) => setCurrentPassword(e.target.value)}
            placeholder={t('initialSetup.currentPasswordPlaceholder')}
            required
          />
        </Field>

        <div className="flex flex-col gap-4 border-t border-subtle pt-5">
          <h2 className="text-label text-fg">{t('initialSetup.newCredentials')}</h2>

          <Field label={t('initialSetup.newUsername')} error={errorFor('newUsername')}>
            <Input
              ref={(el) => { inputs.current.newUsername = el }}
              type="text"
              id="newUsername"
              autoComplete="username"
              value={newUsername}
              onChange={(e) => setNewUsername(e.target.value)}
              placeholder={t('initialSetup.newUsernamePlaceholder')}
              required
              minLength={3}
            />
          </Field>

          <Field label={t('initialSetup.newPassword')} error={errorFor('newPassword')}>
            <Input
              ref={(el) => { inputs.current.newPassword = el }}
              type="password"
              id="newPassword"
              autoComplete="new-password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              placeholder={t('initialSetup.newPasswordPlaceholder')}
              required
              minLength={8}
            />
          </Field>

          <Field label={t('initialSetup.confirmPassword')} error={errorFor('confirmPassword')}>
            <Input
              ref={(el) => { inputs.current.confirmPassword = el }}
              type="password"
              id="confirmPassword"
              autoComplete="new-password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              placeholder={t('initialSetup.confirmPasswordPlaceholder')}
              required
            />
          </Field>

          <Field
            label={
              <>
                {t('initialSetup.newEmail')}
                <span className="ms-1.5 text-caption font-normal text-fg-subtle">{t('initialSetup.optional')}</span>
              </>
            }
            hint={t('initialSetup.newEmailHint')}
          >
            <Input
              type="email"
              id="newEmail"
              autoComplete="email"
              value={newEmail}
              onChange={(e) => setNewEmail(e.target.value)}
              placeholder={t('initialSetup.newEmailPlaceholder')}
            />
          </Field>
        </div>

        <Button type="submit" variant="primary" size="lg" block loading={loading}>
          {loading ? t('initialSetup.submitting') : t('initialSetup.submit')}
        </Button>
      </form>
    </AuthLayout>
  )
}
