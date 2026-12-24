import { useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import {
  getGlobalChallengeConfig,
  updateGlobalChallengeConfig,
  getChallengeStats,
  type ChallengeConfig,
  type ChallengeConfigRequest,
} from '../api/challenge';
import { HelpTip } from './common/HelpTip';
import { usePageVisibility } from '../hooks/usePageVisibility';
import { Button, Checkbox, ErrorBanner, Field, Input, Notice, PageHeader, Section, Select, Skeleton, StatCard, Textarea } from './ui';
import { usePermissions } from '../hooks/usePermissions';
import { UnsavedGuard } from './shell/UnsavedGuard';
import { withEdit } from '../utils/withEdit';

/** What NPG stores while nobody chose a title or message. The page then shows its own in the visitor's language. */
const UNTOUCHED = [
  'Are you human?',
  'Complete the check below to continue.',
  'Security Check',
  'Please complete the security check to continue.',
];
const ownText = (text: string) => (UNTOUCHED.includes(text) ? '' : text);
const withOwnTexts = (config: ChallengeConfig): ChallengeConfig => ({
  ...config,
  page_title: ownText(config.page_title),
  page_message: ownText(config.page_message),
});

/** A label with its help tip, for a Field. */
function Label({ text, help }: { text: string; help: string }) {
  return (
    <span className="inline-flex items-center">
      {text}
      <HelpTip content={help} />
    </span>
  );
}

export default function ChallengeSettings() {
  const { t } = useTranslation('settings');
  const queryClient = useQueryClient();
  const isVisible = usePageVisibility();
  const canWrite = usePermissions().can('settings:write');
  const [editedConfig, setEditedConfig] = useState<ChallengeConfigRequest>({});
  const [saveMessage, setSaveMessage] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const { data: config, isLoading, error: loadError, refetch } = useQuery({
    queryKey: ['challengeConfig'],
    queryFn: getGlobalChallengeConfig,
    select: withOwnTexts,
  });

  // Challenge stats are eventually-consistent counters — 5min cadence is
  // plenty for an admin screen. Pause entirely when the tab is hidden.
  const { data: stats } = useQuery({
    queryKey: ['challengeStats'],
    queryFn: () => getChallengeStats(),
    refetchInterval: isVisible ? 5 * 60 * 1000 : false,
  });

  const updateMutation = useMutation({
    mutationFn: updateGlobalChallengeConfig,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['challengeConfig'] });
      setEditedConfig({});
      setSaveMessage({ type: 'success', text: t('captcha.messages.saveSuccess') });
      setTimeout(() => setSaveMessage(null), 3000);
    },
    onError: (error: Error) => {
      setSaveMessage({ type: 'error', text: `${t('messages.saveFailed')}: ${error.message}` });
      setTimeout(() => setSaveMessage(null), 5000);
    },
  });

  const handleChange = <K extends keyof ChallengeConfigRequest>(key: K, value: ChallengeConfigRequest[K]) => {
    setEditedConfig((prev) => withEdit(prev, config, key, value));
  };

  const handleSave = () => {
    if (Object.keys(editedConfig).length > 0) {
      updateMutation.mutate(editedConfig);
    }
  };

  const getValue = <K extends keyof ChallengeConfig>(key: K): ChallengeConfig[K] | undefined => {
    if (key in editedConfig) {
      return (editedConfig as Partial<ChallengeConfig>)[key] as ChallengeConfig[K];
    }
    return config?.[key];
  };

  const isModified = Object.keys(editedConfig).length > 0;

  const title = t('navigation:subTabs.settings.captcha');

  if (isLoading) {
    return (
      <div className="flex flex-col gap-4" aria-busy="true">
        <PageHeader title={title} description={t('captcha.description')} />
        <Skeleton className="h-28 rounded-section" />
        <Skeleton className="h-80 rounded-section" />
      </div>
    );
  }

  if (loadError) {
    return (
      <div className="flex flex-col gap-4">
        <PageHeader title={title} description={t('captcha.description')} />
        <ErrorBanner title={t('common:messages.loadingError')} detail={(loadError as Error).message} onRetry={() => refetch()} />
      </div>
    );
  }

  const challengeType = getValue('challenge_type') ?? 'recaptcha_v2';

  return (
    <div className="flex flex-col gap-4">
      <PageHeader title={title} description={t('captcha.description')} />

      {stats && (
        <section aria-label={t('captcha.stats.title')} className="grid grid-cols-2 gap-3 md:grid-cols-4">
          <StatCard label={t('captcha.stats.total')} value={stats.total_challenges} />
          <StatCard label={t('captcha.stats.passed')} value={stats.passed_challenges} />
          <StatCard label={t('captcha.stats.failed')} value={stats.failed_challenges} />
          <StatCard label={t('captcha.stats.activeTokens')} value={stats.active_tokens} />
        </section>
      )}

      {/* A role without settings:write reads the settings; the fieldset disables every control. (#222) */}
      <fieldset disabled={!canWrite} className="m-0 flex min-w-0 flex-col gap-4 border-0 p-0">
        <Section title={t('captcha.provider.title')} level={2}>
          <label className={`flex items-start gap-3 ${canWrite ? 'cursor-pointer' : ''}`}>
            <Checkbox
              checked={getValue('enabled') ?? false}
              onChange={(e) => handleChange('enabled', e.target.checked)}
              className="mt-px"
            />
            <span className="flex flex-col gap-0.5">
              <span className="text-sm font-semibold text-fg">{t('captcha.enable.label')}</span>
              <span className="text-caption text-fg-subtle">{t('captcha.enable.description')}</span>
            </span>
          </label>

          <Field
            label={
              <Label
                text={t('captcha.provider.subTitle')}
                help={
                  challengeType === 'recaptcha_v3' ? t('captcha.provider.help.recaptcha_v3')
                    : challengeType === 'turnstile' ? t('captcha.provider.help.turnstile')
                      : t('captcha.provider.help.recaptcha_v2')
                }
              />
            }
            hint={
              <span className="flex flex-wrap gap-x-3 gap-y-0.5">
                <span>{t('captcha.provider.links')}</span>
                <a href="https://www.google.com/recaptcha/admin" target="_blank" rel="noopener noreferrer" className="font-semibold text-accent hover:underline">
                  Google reCAPTCHA Admin Console
                </a>
                <a href="https://dash.cloudflare.com/?to=/:account/turnstile" target="_blank" rel="noopener noreferrer" className="font-semibold text-accent hover:underline">
                  Cloudflare Turnstile Dashboard
                </a>
              </span>
            }
          >
            <Select value={challengeType} onChange={(e) => handleChange('challenge_type', e.target.value)}>
              <option value="recaptcha_v2">{t('captcha.provider.recaptcha_v2')}</option>
              <option value="recaptcha_v3">{t('captcha.provider.recaptcha_v3')}</option>
              <option value="turnstile">{t('captcha.provider.turnstile')}</option>
            </Select>
          </Field>

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <Field label={<Label text={t('captcha.keys.siteKey')} help={t('captcha.keys.siteKeyDesc')} />}>
              <Input
                type="text"
                className="font-mono"
                value={getValue('site_key') ?? ''}
                onChange={(e) => handleChange('site_key', e.target.value)}
                placeholder={t('captcha.keys.siteKeyPlaceholder')}
              />
            </Field>
            <Field
              label={<Label text={t('captcha.keys.secretKey')} help={t('captcha.keys.secretKeyDesc')} />}
              hint={config?.has_secret_key ? t('captcha.keys.secretKeySet') : t('captcha.keys.secretKeyDesc')}
            >
              <Input
                type="password"
                className="font-mono"
                autoComplete="off"
                value={(editedConfig.secret_key !== undefined) ? editedConfig.secret_key : ''}
                onChange={(e) => handleChange('secret_key', e.target.value)}
                placeholder={config?.has_secret_key ? '••••••••••••••••' : t('captcha.keys.secretKeyPlaceholder')}
              />
            </Field>
          </div>

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {challengeType === 'recaptcha_v3' && (
              <Field label={<Label text={t('captcha.recaptcha.score')} help={t('captcha.recaptcha.scoreDesc')} />}>
                <Input
                  type="number"
                  step="0.1"
                  min="0"
                  max="1"
                  value={getValue('min_score') ?? 0.5}
                  onChange={(e) => handleChange('min_score', parseFloat(e.target.value))}
                />
              </Field>
            )}
            <Field label={<Label text={t('captcha.tokenValidity.label')} help={t('captcha.tokenValidity.desc')} />}>
              <Input
                type="number"
                value={getValue('token_validity') ?? 86400}
                onChange={(e) => handleChange('token_validity', parseInt(e.target.value))}
              />
            </Field>
          </div>
        </Section>

        <Section title={t('captcha.appearance.title')} level={2}>
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <Field label={t('captcha.appearance.pageTitle')}>
              <Input
                type="text"
                value={getValue('page_title') ?? ''}
                onChange={(e) => handleChange('page_title', e.target.value)}
                placeholder={t('captcha.appearance.pageTitlePlaceholder')}
              />
            </Field>
            <Field label={t('captcha.appearance.theme')}>
              <Select value={getValue('theme') ?? 'light'} onChange={(e) => handleChange('theme', e.target.value)}>
                <option value="light">{t('captcha.appearance.themeLight')}</option>
                <option value="dark">{t('captcha.appearance.themeDark')}</option>
              </Select>
            </Field>
          </div>
          <Field label={<Label text={t('captcha.appearance.message')} help={t('captcha.appearance.messageDesc')} />}>
            <Textarea
              value={getValue('page_message') ?? ''}
              onChange={(e) => handleChange('page_message', e.target.value)}
              rows={2}
              placeholder={t('captcha.appearance.messagePlaceholder')}
            />
          </Field>
        </Section>
      </fieldset>

      {saveMessage && (
        <Notice tone={saveMessage.type === 'success' ? 'success' : 'danger'} role={saveMessage.type === 'success' ? 'status' : 'alert'}>
          {saveMessage.text}
        </Notice>
      )}

      {/* One save for the page, enabled once something changed. */}
      <div className="flex items-center justify-end gap-3">
        {!canWrite && <p className="me-auto text-caption text-fg-subtle">{t('common:noPermission')}</p>}
        <UnsavedGuard when={isModified && canWrite} />
        <Button
          variant="primary"
          onClick={handleSave}
          disabled={!isModified || !canWrite}
          title={canWrite ? undefined : t('common:noPermission')}
          loading={updateMutation.isPending}
        >
          {t('system.buttons.save')}
        </Button>
      </div>
    </div>
  );
}
