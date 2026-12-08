import { Trans, useTranslation } from 'react-i18next';
import { QRCodeSVG } from 'qrcode.react';
import type { AccountInfo, Setup2FAResponse, Disable2FARequest } from '../../api/auth';
import { Button, Field, Input, Notice } from '../ui';

interface TwoFactorTabProps {
  accountInfo: AccountInfo;
  setup2FAData: Setup2FAResponse | null;
  setSetup2FAData: (data: Setup2FAResponse | null) => void;
  totpCode: string;
  setTotpCode: (code: string) => void;
  setting2FA: boolean;
  showBackupCodes: boolean;
  setShowBackupCodes: (show: boolean) => void;
  /** Issued by the enable call, which is the write that stored their hashes. */
  backupCodes: string[];
  disableForm: Disable2FARequest;
  setDisableForm: (form: Disable2FARequest) => void;
  disabling2FA: boolean;
  onSetup2FA: () => Promise<void>;
  onEnable2FA: (e: React.FormEvent) => Promise<void>;
  onDisable2FA: (e: React.FormEvent) => Promise<void>;
}

export function TwoFactorTab({
  accountInfo,
  setup2FAData,
  setSetup2FAData,
  totpCode,
  setTotpCode,
  setting2FA,
  showBackupCodes,
  setShowBackupCodes,
  backupCodes,
  disableForm,
  setDisableForm,
  disabling2FA,
  onSetup2FA,
  onEnable2FA,
  onDisable2FA,
}: TwoFactorTabProps) {
  const { t } = useTranslation(['auth', 'common']);

  return (
    <div className="flex flex-col gap-5">
      {!accountInfo.totp_enabled ? (
        <>
          {!setup2FAData ? (
            <div className="flex flex-col items-center gap-4 py-4 text-center">
              <p className="max-w-md text-pretty text-fg-muted">{t('account.twoFactor.description')}</p>
              <Button variant="primary" onClick={onSetup2FA} loading={setting2FA}>
                {setting2FA ? t('account.twoFactor.settingUp') : t('account.twoFactor.enable')}
              </Button>
            </div>
          ) : !showBackupCodes ? (
            <div className="flex flex-col gap-4">
              <div className="flex flex-col items-center gap-4 text-center">
                <p className="text-fg-muted">{t('account.twoFactor.scanQR')}</p>
                {/* The padding is the QR quiet zone: qrcode.react defaults
                    marginSize to 0, so restyling this wrapper can make the code
                    unscannable. The white stays white in dark mode for the same
                    reason. QRCodeSVG emits its own role="img", so the label
                    goes through its title prop rather than a second one here. */}
                <div className="inline-block rounded-control bg-[#fff] p-4">
                  <QRCodeSVG
                    value={setup2FAData.qr_code_url}
                    size={192}
                    level="M"
                    title={t('account.twoFactor.qrAlt')}
                  />
                </div>
              </div>
              <div className="flex flex-col gap-2 rounded-control bg-well p-4">
                <p className="text-caption text-fg-subtle">{t('account.twoFactor.manualEntry')}</p>
                <code className="font-mono text-sm break-all text-fg select-all">{setup2FAData.secret}</code>
              </div>
              <form onSubmit={onEnable2FA} className="flex flex-col gap-4">
                <Field label={t('account.twoFactor.enterCode')}>
                  <Input
                    type="text"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    value={totpCode}
                    onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                    className="text-center font-mono tracking-[0.3em]"
                    placeholder="000000"
                    maxLength={6}
                    required
                  />
                </Field>
                <div className="flex gap-2">
                  <Button type="submit" variant="primary" loading={setting2FA} disabled={totpCode.length !== 6}>
                    {setting2FA ? t('account.twoFactor.verifying') : t('account.twoFactor.verifyEnable')}
                  </Button>
                  <Button onClick={() => { setSetup2FAData(null); setTotpCode(''); }}>
                    {t('common:buttons.cancel')}
                  </Button>
                </div>
              </form>
            </div>
          ) : (
            <div className="flex flex-col gap-4">
              <Notice tone="warning">
                <p className="font-semibold">{t('account.twoFactor.backupCodes.title')}</p>
                <p className="mt-0.5">{t('account.twoFactor.backupCodes.description')}</p>
              </Notice>
              <ul className="grid grid-cols-2 gap-2" aria-label={t('account.twoFactor.backupCodes.title')}>
                {backupCodes.map((code, i) => (
                  <li key={i}>
                    <code className="block rounded-control-sm bg-well px-3 py-1.5 text-center font-mono text-fg select-all">
                      {code}
                    </code>
                  </li>
                ))}
              </ul>
              <Button variant="primary" block onClick={() => { setSetup2FAData(null); setShowBackupCodes(false); setTotpCode(''); }}>
                {t('account.twoFactor.done')}
              </Button>
            </div>
          )}
        </>
      ) : (
        <div className="flex flex-col gap-4">
          <Notice tone="success">
            {/* <Trans> auto-escapes interpolations; the <strong> tag in the
                locale string maps to a real element — no raw-HTML sink. */}
            <Trans t={t} i18nKey="account.twoFactor.enabled" components={{ strong: <strong /> }} />
          </Notice>
          <form onSubmit={onDisable2FA} className="flex max-w-md flex-col gap-4">
            <p className="text-fg-muted">{t('account.twoFactor.disablePrompt')}</p>
            <Field label={t('login.password')}>
              <Input
                type="password"
                autoComplete="current-password"
                value={disableForm.password}
                onChange={(e) => setDisableForm({ ...disableForm, password: e.target.value })}
                required
              />
            </Field>
            <Field label={t('account.twoFactor.disableCodeLabel')} hint={t('account.twoFactor.disableCodeHint')}>
              <Input
                type="text"
                autoComplete="one-time-code"
                value={disableForm.totp_code}
                /* Same filter as the login form: a 6-digit TOTP or an
                   8-character backup code. Turning 2FA off is exactly when the
                   authenticator may be gone, so requiring a code from it made
                   backup codes a one-way door. */
                onChange={(e) => setDisableForm({ ...disableForm, totp_code: e.target.value.toUpperCase().replace(/[^0-9A-Z]/g, '').slice(0, 8) })}
                className="text-center font-mono tracking-[0.3em]"
                placeholder="000000"
                maxLength={8}
                required
              />
            </Field>
            <div>
              <Button type="submit" variant="danger" loading={disabling2FA}>
                {disabling2FA ? t('account.twoFactor.disabling') : t('account.twoFactor.disable')}
              </Button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
