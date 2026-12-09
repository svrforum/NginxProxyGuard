import { useEffect, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  getAccountInfo,
  changePassword,
  changeUsername,
  setup2FA,
  enable2FA,
  disable2FA,
  setFontFamily as setFontFamilyAPI,
  AccountInfo,
  Setup2FAResponse,
  ChangePasswordRequest,
  ChangeUsernameRequest,
  Disable2FARequest
} from '../api/auth'
import { updateSystemSettings } from '../api/settings'
import { useLanguage } from '../i18n/hooks/useLanguage'
import APITokenManager from './APITokenManager'
import { ProfileTab, USERNAME_INPUT_ID } from './account/ProfileTab'
import { PasswordTab, NEW_PASSWORD_INPUT_ID, CONFIRM_PASSWORD_INPUT_ID, type PasswordField } from './account/PasswordTab'
import { TwoFactorTab } from './account/TwoFactorTab'
import { LanguageFontTab } from './account/LanguageFontTab'
import { formatDateTime } from '../utils/dateTime'
import ModalShell from './common/ModalShell'
import { Button, ModalBody, ModalHeader, ModalTabs, Notice, Spinner, Tab } from './ui'

export type AccountTab = 'info' | 'password' | '2fa' | 'api-tokens'

interface AccountSettingsProps {
  /** The tab it opens on (Settings › API tokens opens 'api-tokens'). */
  initialTab?: AccountTab
  onClose: () => void
  onLogout: () => void
}

export default function AccountSettings({ initialTab = 'info', onClose, onLogout }: AccountSettingsProps) {
  const { t } = useTranslation(['auth', 'common', 'navigation'])
  const { currentLanguage, changeLanguage, supportedLanguages, languageNames } = useLanguage(true)
  const [activeTab, setActiveTab] = useState<AccountTab>(initialTab)
  const [accountInfo, setAccountInfo] = useState<AccountInfo | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [loadFailed, setLoadFailed] = useState(false)
  const [success, setSuccess] = useState('')
  // Checks made before sending are shown under the field they are about.
  const [passwordFieldError, setPasswordFieldError] = useState<{ field: PasswordField; message: string } | null>(null)
  const [usernameError, setUsernameError] = useState('')
  const titleId = useId()

  const failPassword = (field: PasswordField, message: string) => {
    setPasswordFieldError({ field, message })
    document.getElementById(field === 'new_password' ? NEW_PASSWORD_INPUT_ID : CONFIRM_PASSWORD_INPUT_ID)?.focus()
  }

  // Password change state
  const [passwordForm, setPasswordForm] = useState({
    current_password: '',
    new_password: '',
    new_password_confirm: ''
  })
  const [changingPassword, setChangingPassword] = useState(false)

  // 2FA state
  const [setup2FAData, setSetup2FAData] = useState<Setup2FAResponse | null>(null)
  const [totpCode, setTotpCode] = useState('')
  const [setting2FA, setSetting2FA] = useState(false)
  const [showBackupCodes, setShowBackupCodes] = useState(false)
  const [backupCodes, setBackupCodes] = useState<string[]>([])
  const [disableForm, setDisableForm] = useState<Disable2FARequest>({
    password: '',
    totp_code: ''
  })
  const [disabling2FA, setDisabling2FA] = useState(false)

  // Font family state
  const [currentFontFamily, setCurrentFontFamily] = useState('system')
  const [changingFont, setChangingFont] = useState(false)

  // Username change state
  const [usernameForm, setUsernameForm] = useState<ChangeUsernameRequest>({
    current_password: '',
    new_username: ''
  })
  const [changingUsername, setChangingUsername] = useState(false)
  const [showUsernameForm, setShowUsernameForm] = useState(false)

  useEffect(() => {
    loadAccountInfo()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const loadAccountInfo = async () => {
    try {
      setLoading(true)
      setLoadFailed(false)
      const info = await getAccountInfo()
      setAccountInfo(info)
      setCurrentFontFamily(info.font_family || 'system')
    } catch (err) {
      setLoadFailed(true)
      setError(err instanceof Error ? err.message : t('errors.failedToLoadAccount'))
    } finally {
      setLoading(false)
    }
  }

  const handleFontFamilyChange = async (fontFamily: string) => {
    try {
      setChangingFont(true)
      // Update user preference
      await setFontFamilyAPI(fontFamily)
      // Update system-wide setting (for welcome/403 pages)
      await updateSystemSettings({ ui_font_family: fontFamily })
      setCurrentFontFamily(fontFamily)
      // Apply font globally
      document.documentElement.setAttribute('data-font', fontFamily)
      localStorage.setItem('npg_font_family', fontFamily)
    } catch (err) {
      setError(err instanceof Error ? err.message : t('common:messages.saveFailed'))
    } finally {
      setChangingFont(false)
    }
  }

  const handlePasswordChange = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setSuccess('')
    setPasswordFieldError(null)

    if (passwordForm.new_password !== passwordForm.new_password_confirm) {
      failPassword('new_password_confirm', t('account.password.mismatch'))
      return
    }

    if (passwordForm.new_password.length < 10) {
      failPassword('new_password', t('account.password.minLengthError'))
      return
    }

    try {
      setChangingPassword(true)
      await changePassword(passwordForm as ChangePasswordRequest)
      setSuccess(t('account.password.success'))
      setPasswordForm({ current_password: '', new_password: '', new_password_confirm: '' })
    } catch (err) {
      setError(err instanceof Error ? err.message : t('errors.failedToChangePassword'))
    } finally {
      setChangingPassword(false)
    }
  }

  const handleUsernameChange = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setSuccess('')
    setUsernameError('')

    const usernameProblem =
      usernameForm.new_username.length < 3
        ? t('account.username.minLengthError')
        : usernameForm.new_username === accountInfo?.username
          ? t('account.username.sameAsCurrentError')
          : ''
    if (usernameProblem) {
      setUsernameError(usernameProblem)
      document.getElementById(USERNAME_INPUT_ID)?.focus()
      return
    }

    try {
      setChangingUsername(true)
      const result = await changeUsername(usernameForm as ChangeUsernameRequest)
      setSuccess(t('account.username.success'))
      setUsernameForm({ current_password: '', new_username: '' })
      setShowUsernameForm(false)
      // Reload account info to reflect the new username
      if (accountInfo) {
        setAccountInfo({ ...accountInfo, username: result.username })
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : t('errors.failedToChangeUsername'))
    } finally {
      setChangingUsername(false)
    }
  }

  const handleSetup2FA = async () => {
    setError('')
    try {
      setSetting2FA(true)
      const data = await setup2FA()
      setSetup2FAData(data)
    } catch (err) {
      setError(err instanceof Error ? err.message : t('errors.failedToSetup2FA'))
    } finally {
      setSetting2FA(false)
    }
  }

  const handleEnable2FA = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')

    if (!totpCode || totpCode.length !== 6) {
      setError(t('account.twoFactor.invalidCode'))
      return
    }

    try {
      setSetting2FA(true)
      // Backup codes come back from the enable call, not from setup. Setup can
      // be run more than once (the secret is kept so an already-scanned QR
      // keeps working), so codes issued there could be overwritten before the
      // enrolment finished and the screen would show a set the database had
      // never stored. These are the codes that were just hashed (#305).
      const enabled = await enable2FA({ totp_code: totpCode })
      setBackupCodes(enabled.backup_codes)
      setSuccess(t('account.twoFactor.enableSuccess'))
      setShowBackupCodes(true)
      await loadAccountInfo()
    } catch (err) {
      setError(err instanceof Error ? err.message : t('errors.failedToEnable2FA'))
    } finally {
      setSetting2FA(false)
    }
  }

  const handleDisable2FA = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')

    try {
      setDisabling2FA(true)
      await disable2FA(disableForm as Disable2FARequest)
      setSuccess(t('account.twoFactor.disableSuccess'))
      setSetup2FAData(null)
      setTotpCode('')
      setDisableForm({ password: '', totp_code: '' })
      await loadAccountInfo()
    } catch (err) {
      setError(err instanceof Error ? err.message : t('errors.failedToDisable2FA'))
    } finally {
      setDisabling2FA(false)
    }
  }

  const formatDate = (dateStr?: string) => {
    if (!dateStr) return t('account.info.never')
    return formatDateTime(dateStr)
  }

  const wide = activeTab === 'api-tokens'
  const tabs: [AccountTab, string][] = [
    ['info', t('account.tabs.info')],
    ['password', t('account.tabs.password')],
    ['2fa', t('account.tabs.twoFactor')],
    ['api-tokens', t('account.tabs.apiTokens')],
  ]

  return (
    <ModalShell
      isOpen
      onClose={onClose}
      labelledById={titleId}
      panelClassName={wide ? 'max-w-5xl' : 'max-w-2xl'}
      bodyScroll
    >
      <ModalHeader title={t('account.title')} titleId={titleId} onClose={onClose} closeLabel={t('common:buttons.close')} />

      {!loading && !loadFailed && (
        <ModalTabs>
          {tabs.map(([key, label]) => (
            <Tab
              key={key}
              selected={activeTab === key}
              onClick={() => {
                setActiveTab(key)
                setError('')
                setSuccess('')
                setPasswordFieldError(null)
                setUsernameError('')
              }}
            >
              {label}
            </Tab>
          ))}
        </ModalTabs>
      )}

      <ModalBody variant="surface" className="pt-5">
        {loading ? (
          <div className="flex flex-col items-center gap-3 py-12 text-fg-muted">
            <Spinner size={32} className="text-accent" />
            <p>{t('account.loading')}</p>
          </div>
        ) : loadFailed ? (
          <Notice tone="danger" role="alert">
            <p>{error}</p>
            <Button size="sm" className="mt-3" onClick={() => { setError(''); loadAccountInfo() }}>
              {t('common:buttons.retry')}
            </Button>
          </Notice>
        ) : (
          <>
            {error && (
              <Notice tone="danger" role="alert">
                {error}
              </Notice>
            )}
            {success && (
              <Notice tone="success" role="status">
                {success}
              </Notice>
            )}

            {/* Account Info Tab */}
            {activeTab === 'info' && accountInfo && (
              <ProfileTab
                accountInfo={accountInfo}
                formatDate={formatDate}
                showUsernameForm={showUsernameForm}
                setShowUsernameForm={(show) => {
                  setShowUsernameForm(show)
                  if (!show) setUsernameError('')
                }}
                usernameForm={usernameForm}
                setUsernameForm={setUsernameForm}
                changingUsername={changingUsername}
                onUsernameChange={handleUsernameChange}
                usernameError={usernameError || undefined}
                onLogout={onLogout}
              >
                <LanguageFontTab
                  currentLanguage={currentLanguage}
                  supportedLanguages={supportedLanguages}
                  languageNames={languageNames}
                  changeLanguage={changeLanguage}
                  currentFontFamily={currentFontFamily}
                  changingFont={changingFont}
                  onFontFamilyChange={handleFontFamilyChange}
                />
              </ProfileTab>
            )}

            {/* Password Tab */}
            {activeTab === 'password' && (
              <PasswordTab
                passwordForm={passwordForm}
                setPasswordForm={setPasswordForm}
                changingPassword={changingPassword}
                onSubmit={handlePasswordChange}
                fieldError={passwordFieldError}
              />
            )}

            {/* 2FA Tab */}
            {activeTab === '2fa' && accountInfo && (
              <TwoFactorTab
                accountInfo={accountInfo}
                setup2FAData={setup2FAData}
                setSetup2FAData={setSetup2FAData}
                totpCode={totpCode}
                setTotpCode={setTotpCode}
                setting2FA={setting2FA}
                showBackupCodes={showBackupCodes}
                setShowBackupCodes={setShowBackupCodes}
                backupCodes={backupCodes}
                disableForm={disableForm}
                setDisableForm={setDisableForm}
                disabling2FA={disabling2FA}
                onSetup2FA={handleSetup2FA}
                onEnable2FA={handleEnable2FA}
                onDisable2FA={handleDisable2FA}
              />
            )}

            {/* API Tokens Tab */}
            {activeTab === 'api-tokens' && <APITokenManager />}
          </>
        )}
      </ModalBody>
    </ModalShell>
  )
}
