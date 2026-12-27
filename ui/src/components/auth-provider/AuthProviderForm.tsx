import { useId, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { createAuthProvider, updateAuthProvider } from '../../api/auth-provider';
import type { AuthProvider, AuthProviderType, CreateAuthProviderRequest } from '../../types/auth-provider';
import { useDiscardGuard } from '../../hooks/useDiscardGuard';
import { DockerContainerSelector } from '../proxy-host/DockerContainerSelector';
import {
  Button,
  Checkbox,
  Field,
  IconBox,
  Input,
  ModalBody,
  ModalFooter,
  ModalHeader,
  ModalShell,
  Notice,
  Section,
  Select,
} from '../ui';

type SigninMode = 'location_header' | 'redirect_template';

interface AuthProviderFormProps {
  provider: AuthProvider | null;
  onClose: () => void;
  onSuccess: () => void;
}

export function AuthProviderForm({ provider, onClose, onSuccess }: AuthProviderFormProps) {
  const { t } = useTranslation(['authProvider', 'common']);
  const titleId = useId();
  const [name, setName] = useState(provider?.name || '');
  const [type, setType] = useState<AuthProviderType>(provider?.type || 'authelia');
  const [providerUrl, setProviderUrl] = useState(provider?.provider_url || '');
  const [verifyPath, setVerifyPath] = useState(provider?.config?.verify_path || '');
  // The API takes a redirect without a mode, and nginx then uses the redirect.
  const [signinMode, setSigninMode] = useState<SigninMode>(
    provider?.config?.signin_mode || (provider?.config?.signin_redirect ? 'redirect_template' : 'location_header'),
  );
  const [signinRedirect, setSigninRedirect] = useState(provider?.config?.signin_redirect || '');
  const [cookiePassthrough, setCookiePassthrough] = useState(provider?.config?.cookie_passthrough ?? false);
  const [largeBuffers, setLargeBuffers] = useState(provider?.config?.large_buffers ?? false);
  // Docker-container target (#181). When containerName is set, provider_url is the
  // resolved scheme://ip:port and is auto-re-resolved on IP change by the backend.
  const [containerName, setContainerName] = useState(provider?.container_name || '');
  const [containerNetwork, setContainerNetwork] = useState(provider?.container_network || '');
  const [containerPort, setContainerPort] = useState<number | undefined>(provider?.container_port);
  const [containerScheme, setContainerScheme] = useState(provider?.container_scheme || 'http');
  const [showDockerSelector, setShowDockerSelector] = useState(false);
  const [error, setError] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);

  const isContainer = !!containerName;

  // Esc and × ask before throwing typed input away; Cancel stays a plain close.
  // The docker picker sits on top and owns Esc while it is open.
  const snapshot = JSON.stringify([
    name, type, providerUrl, verifyPath, signinMode, signinRedirect, cookiePassthrough, largeBuffers,
    containerName, containerNetwork, containerPort, containerScheme,
  ]);
  const requestClose = useDiscardGuard(
    snapshot,
    onClose,
    { title: t('messages.discardConfirm'), confirmLabel: t('actions.discard') },
    isSubmitting || showDockerSelector,
  );

  const handlePickContainer = (host: string, port: number, picked: string, network: string) => {
    setContainerName(picked);
    setContainerNetwork(network);
    setContainerPort(port);
    setProviderUrl(`${containerScheme}://${host}:${port}`);
  };

  const handleClearContainer = () => {
    setContainerName('');
    setContainerNetwork('');
    setContainerPort(undefined);
    // Drop the resolved container IP too, so unbinding forces the operator to enter a
    // real manual address instead of silently saving a now-stale container IP. (#181)
    setProviderUrl('');
  };

  // Rebuild the displayed URL with a new scheme, preserving the resolved host:port.
  const handleSchemeChange = (scheme: string) => {
    setContainerScheme(scheme);
    const hostPort = providerUrl.replace(/^[a-z]+:\/\//i, '');
    setProviderUrl(`${scheme}://${hostPort}`);
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    setIsSubmitting(true);
    try {
      const data: CreateAuthProviderRequest = {
        name,
        type,
        provider_url: providerUrl,
        // Container target: send the binding when set; send "" to clear a previously
        // container-backed provider (the backend treats empty name as "unbind").
        container_name: isContainer ? containerName : provider?.container_name ? '' : undefined,
        container_network: isContainer ? containerNetwork : undefined,
        container_port: isContainer ? containerPort : undefined,
        container_scheme: isContainer ? containerScheme : undefined,
        config:
          type === 'custom'
            ? {
                // Headers and public paths are set through the API and not shown
                // here; without them the save would remove them.
                ...(provider?.type === 'custom' ? provider.config : undefined),
                verify_path: verifyPath || undefined,
                signin_mode: signinMode,
                signin_redirect: signinMode !== 'location_header' ? signinRedirect || undefined : undefined,
                cookie_passthrough: cookiePassthrough,
                large_buffers: largeBuffers,
              }
            : undefined,
      };
      if (provider) await updateAuthProvider(provider.id, data);
      else await createAuthProvider(data);
      onSuccess();
    } catch (err) {
      setError(err instanceof Error ? err.message : t('messages.saveError'));
    } finally {
      setIsSubmitting(false);
    }
  };

  const helpKey = type === 'authelia' ? 'help.authelia' : type === 'authentik' ? 'help.authentik' : 'help.custom';

  return (
    <>
      <ModalShell
        isOpen
        onClose={requestClose}
        closeOnBackdrop={false}
        panelClassName="max-w-2xl"
        labelledById={titleId}
        bodyScroll
      >
        <ModalHeader
          titleId={titleId}
          title={provider ? t('form.editTitle') : t('form.newTitle')}
          subtitle={provider?.name}
          onClose={requestClose}
          closeLabel={t('common:buttons.close')}
        />
        <form onSubmit={handleSubmit} className="flex min-h-0 flex-1 flex-col">
          <ModalBody>
            {error && (
              <Notice role="alert" tone="danger">
                {error}
              </Notice>
            )}

            <Section>
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label={t('form.name')}>
                  <Input
                    type="text"
                    name="name"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    required
                    placeholder={t('form.namePlaceholder')}
                  />
                </Field>
                <Field label={t('form.type')}>
                  <Select name="type" value={type} onChange={(e) => setType(e.target.value as AuthProviderType)}>
                    <option value="authelia">{t('form.typeAuthelia')}</option>
                    <option value="authentik">{t('form.typeAuthentik')}</option>
                    <option value="custom">{t('form.typeCustom')}</option>
                  </Select>
                </Field>
              </div>
              <p className="text-caption text-fg-muted">{t(helpKey)}</p>
            </Section>

            <Section
              title={t('form.providerUrl')}
              action={
                !isContainer && (
                  <Button variant="ghost" size="sm" leadingIcon={<IconBox />} onClick={() => setShowDockerSelector(true)}>
                    {t('form.pickContainer')}
                  </Button>
                )
              }
            >
              {isContainer ? (
                <>
                  <div className="flex items-center gap-3 rounded-control bg-well px-3.5 py-2.5">
                    <IconBox size={18} className="shrink-0 text-fg-subtle" />
                    <div className="min-w-0 flex-1 text-sm">
                      <span className="font-semibold text-fg">{containerName}</span>
                      <span className="text-fg-muted">
                        {' '}
                        · {containerNetwork || '—'}
                        {containerPort ? ` · :${containerPort}` : ''}
                      </span>
                    </div>
                    <Button size="sm" variant="ghost" onClick={handleClearContainer}>
                      {t('form.unbindContainer')}
                    </Button>
                  </div>
                  <Field hint={t('help.containerUrl')}>
                    {(control) => (
                      <div className="grid grid-cols-[6rem_minmax(0,1fr)] gap-2">
                        <Select
                          value={containerScheme}
                          onChange={(e) => handleSchemeChange(e.target.value)}
                          aria-label={t('form.providerUrl')}
                        >
                          <option value="http">http</option>
                          <option value="https">https</option>
                        </Select>
                        <Input
                          {...control}
                          type="text"
                          value={providerUrl}
                          readOnly
                          aria-label={t('form.providerUrl')}
                          className="font-mono text-fg-muted"
                        />
                      </div>
                    )}
                  </Field>
                </>
              ) : (
                <Field hint={t('help.providerUrl')}>
                  <Input
                    type="text"
                    name="provider_url"
                    value={providerUrl}
                    onChange={(e) => setProviderUrl(e.target.value)}
                    required
                    aria-label={t('form.providerUrl')}
                    placeholder={t('form.providerUrlPlaceholder')}
                    className="font-mono"
                  />
                </Field>
              )}
            </Section>

            {type === 'custom' && (
              <Section title={t('form.typeCustom')}>
                <Field label={t('form.verifyPath')}>
                  <Input
                    type="text"
                    value={verifyPath}
                    onChange={(e) => setVerifyPath(e.target.value)}
                    placeholder="/oauth2/auth"
                    className="font-mono"
                  />
                </Field>
                <Field label={t('form.signinMode')}>
                  <Select value={signinMode} onChange={(e) => setSigninMode(e.target.value as SigninMode)}>
                    <option value="location_header">{t('form.signinModeLocationHeader')}</option>
                    <option value="redirect_template">{t('form.signinModeRedirectTemplate')}</option>
                  </Select>
                </Field>
                {signinMode !== 'location_header' && (
                  <Field label={t('form.signinRedirect')}>
                    <Input
                      type="text"
                      value={signinRedirect}
                      onChange={(e) => setSigninRedirect(e.target.value)}
                      placeholder="/oauth2/sign_in?rd=$scheme://$host$request_uri"
                      className="font-mono"
                    />
                  </Field>
                )}
                <div className="flex flex-col gap-3">
                  <Checkbox
                    checked={cookiePassthrough}
                    onChange={(e) => setCookiePassthrough(e.target.checked)}
                    label={t('form.cookiePassthrough')}
                  />
                  <Checkbox
                    checked={largeBuffers}
                    onChange={(e) => setLargeBuffers(e.target.checked)}
                    label={t('form.largeBuffers')}
                  />
                </div>
              </Section>
            )}
          </ModalBody>
          <ModalFooter>
            <Button onClick={onClose}>{t('actions.cancel')}</Button>
            <Button type="submit" variant="primary" loading={isSubmitting}>
              {isSubmitting ? t('actions.save') : provider ? t('common:buttons.save') : t('actions.create')}
            </Button>
          </ModalFooter>
        </form>
      </ModalShell>

      {/* Outside the panel: its scale transform would pin a fixed overlay inside it. */}
      <DockerContainerSelector
        isOpen={showDockerSelector}
        onClose={() => setShowDockerSelector(false)}
        onSelect={handlePickContainer}
      />
    </>
  );
}
