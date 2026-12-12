import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { login, verify2FA } from '../api/auth'
import { fetchPublicSSOProviders, ssoStartURL } from '../api/sso'
import { LanguageSwitcher } from './LanguageSwitcher'
import { AuthLayout } from './AuthLayout'
import { Button, Field, IconChevronRight, Input, Notice } from './ui'

interface LoginProps {
  onLogin: () => void
}

/** Buttons for every enabled identity provider, above the password form.
 *
 *  The password form is never removed. NPG is often the reverse proxy in front
 *  of the very IdP being used, so requiring SSO would mean a dead IdP container
 *  locks the operator out of the tool needed to fix it. (#227)
 */
function SSOButtons({ onChoose }: { onChoose: (slug: string) => void }) {
  const { t } = useTranslation('auth')
  const { data } = useQuery({
    queryKey: ['sso-providers-public'],
    queryFn: fetchPublicSSOProviders,
    staleTime: 60_000,
    retry: false,
  })
  const providers = data?.data ?? []
  if (providers.length === 0) return null

  return (
    <div className="flex flex-col gap-2">
      {providers.map((p) => (
        <Button
          key={p.id}
          size="lg"
          block
          data-sso={p.slug}
          onClick={() => onChoose(p.slug)}
          trailingIcon={<IconChevronRight />}
        >
          {t('login.ssoWith', { provider: p.name })}
        </Button>
      ))}
      <div className="mt-3 flex items-center gap-3 text-caption text-fg-subtle">
        <span aria-hidden="true" className="h-px flex-1 bg-[var(--border-subtle)]" />
        {t('login.ssoOr')}
        <span aria-hidden="true" className="h-px flex-1 bg-[var(--border-subtle)]" />
      </div>
    </div>
  )
}

/** The API's two sign-in refusals, in the screen's language. Anything else is shown as sent. */
function localizeLoginError(message: string, t: (key: string) => string): string {
  if (message === 'Invalid username or password') return t('errors.invalidCredentials')
  if (message === 'Too many failed login attempts. Please try again later.') return t('errors.accountLocked')
  return message
}

export function Login({ onLogin }: LoginProps) {
  const { t } = useTranslation(['auth', 'common'])
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [totpCode, setTotpCode] = useState('')
  const [tempToken, setTempToken] = useState('')
  const [requires2FA, setRequires2FA] = useState(false)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  // The SSO callback parks a failure code in the fragment before sending the
  // browser here, so the reason is shown on the form the operator is looking at.
  const [ssoError, setSsoError] = useState(() => {
    const code = new URLSearchParams(window.location.hash.replace(/^#/, '')).get('error')
    if (code) window.history.replaceState(null, '', window.location.pathname)
    return code || ''
  })

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setLoading(true)

    try {
      const response = await login({ username, password })

      if (response.requires_2fa && response.temp_token) {
        setTempToken(response.temp_token)
        setRequires2FA(true)
      } else if (response.token) {
        onLogin()
      }
    } catch (err) {
      setError(err instanceof Error ? localizeLoginError(err.message, t) : t('errors.networkError'))
    } finally {
      setLoading(false)
    }
  }

  const handle2FASubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setLoading(true)

    try {
      await verify2FA({ temp_token: tempToken, totp_code: totpCode })
      onLogin()
    } catch (err) {
      setError(err instanceof Error ? err.message : t('errors.networkError'))
    } finally {
      setLoading(false)
    }
  }

  const handleBackToLogin = () => {
    setRequires2FA(false)
    setTempToken('')
    setTotpCode('')
    setError('')
  }

  return (
    <AuthLayout subtitle={t('navigation:header.subtitle')} footer={<LanguageSwitcher variant="dropdown" className="w-32" />}>
      {!requires2FA ? (
        <>
          <h2 className="text-center text-title-2 text-fg">{t('login.title')}</h2>

          {ssoError && (
            <Notice tone="danger" role="alert">
              {t(`login.ssoErrors.${ssoError}`, { defaultValue: t('login.ssoErrors.failed') })}
            </Notice>
          )}

          <SSOButtons onChoose={(slug) => { setSsoError(''); window.location.href = ssoStartURL(slug) }} />

          <form onSubmit={handleSubmit} className="flex flex-col gap-4">
            {error && (
              <Notice tone="danger" role="alert">
                {error}
              </Notice>
            )}

            <Field label={t('login.email')}>
              <Input
                type="text"
                id="username"
                name="username"
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder={t('login.emailPlaceholder')}
                required
                autoFocus
              />
            </Field>

            <Field label={t('login.password')}>
              <Input
                type="password"
                id="password"
                name="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={t('login.passwordPlaceholder')}
                required
              />
            </Field>

            <Button type="submit" variant="primary" size="lg" block loading={loading} className="mt-1">
              {loading ? t('login.submitting') : t('login.submit')}
            </Button>
          </form>
        </>
      ) : (
        <>
          <div className="text-center">
            <h2 className="text-title-2 text-fg">{t('login.twoFactorTitle')}</h2>
            <p className="mt-1 text-fg-muted">{t('login.twoFactorSubtitle')}</p>
          </div>

          <form onSubmit={handle2FASubmit} className="flex flex-col gap-4">
            {error && (
              <Notice tone="danger" role="alert">
                {error}
              </Notice>
            )}

            <Field label={t('account.twoFactor.disableCodeLabel')} hint={t('login.backupCodeHint')}>
              <Input
                type="text"
                id="totpCode"
                name="totpCode"
                autoComplete="one-time-code"
                value={totpCode}
                /* Accepts a 6-digit TOTP OR an 8-character backup code.
                   This used to be replace(/\D/g,'').slice(0,6), which
                   deleted every letter — so the ten backup codes the
                   product issues (8 chars of base32, A-Z and 2-7) could
                   never be typed here, even though the server accepts them
                   and the line below says you can use one. When someone's
                   authenticator broke, the documented way back in was dead
                   and the only option left was resetting 2FA (#305).
                   Non-alphanumerics are still dropped so spacing from a
                   password manager does not count toward the length; the
                   server decides what is actually valid. */
                onChange={(e) => setTotpCode(e.target.value.toUpperCase().replace(/[^0-9A-Z]/g, '').slice(0, 8))}
                className="text-center font-mono tracking-[0.3em]"
                placeholder="000000"
                maxLength={8}
                required
                autoFocus
              />
            </Field>

            <Button type="submit" variant="primary" size="lg" block loading={loading} disabled={totpCode.length < 6}>
              {loading ? t('common:status.processing') : t('common:buttons.confirm')}
            </Button>
            <Button variant="ghost" block onClick={handleBackToLogin}>
              {t('common:buttons.back')}
            </Button>
          </form>
        </>
      )}
    </AuthLayout>
  )
}
