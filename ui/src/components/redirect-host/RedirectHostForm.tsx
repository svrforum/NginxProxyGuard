import { useId, useState, type FormEvent } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { createRedirectHost, updateRedirectHost } from '../../api/access';
import { listCertificates } from '../../api/certificates';
import type { CreateRedirectHostRequest, RedirectHost } from '../../types/access';
import { useDiscardGuard } from '../../hooks/useDiscardGuard';
import { HelpTip } from '../common/HelpTip';
import {
  Button,
  Checkbox,
  Field,
  Input,
  ModalBody,
  ModalFooter,
  ModalHeader,
  ModalShell,
  Notice,
  Section,
  Select,
  Textarea,
} from '../ui';

interface RedirectHostFormProps {
  redirectHost: RedirectHost | null;
  onClose: () => void;
  onSuccess: () => void;
}

/** A label with its help button next to it. */
function HelpLabel({ text, help }: { text: string; help: string }) {
  return (
    <span className="inline-flex items-center gap-1.5">
      {text}
      <HelpTip contentKey={help} ns="redirectHost" />
    </span>
  );
}

export function RedirectHostForm({ redirectHost, onClose, onSuccess }: RedirectHostFormProps) {
  const { t } = useTranslation(['redirectHost', 'common']);
  const titleId = useId();
  const [domainNames, setDomainNames] = useState(redirectHost?.domain_names?.join('\n') || '');
  const [forwardScheme, setForwardScheme] = useState(redirectHost?.forward_scheme || 'auto');
  const [forwardDomainName, setForwardDomainName] = useState(redirectHost?.forward_domain_name || '');
  const [forwardPath, setForwardPath] = useState(redirectHost?.forward_path || '');
  const [preservePath, setPreservePath] = useState(redirectHost?.preserve_path ?? true);
  const [redirectCode, setRedirectCode] = useState(redirectHost?.redirect_code || 301);
  const [sslEnabled, setSslEnabled] = useState(redirectHost?.ssl_enabled || false);
  const [certificateId, setCertificateId] = useState(redirectHost?.certificate_id || '');
  const [sslForceHttps, setSslForceHttps] = useState(redirectHost?.ssl_force_https || false);
  const [enabled, setEnabled] = useState(redirectHost?.enabled ?? true);
  const [blockExploits, setBlockExploits] = useState(redirectHost?.block_exploits || false);
  const [error, setError] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);

  const { data: certificates } = useQuery({
    queryKey: ['certificates'],
    queryFn: () => listCertificates(),
  });

  // Esc and × ask before throwing typed input away; Cancel stays a plain close.
  const snapshot = JSON.stringify([
    domainNames, forwardScheme, forwardDomainName, forwardPath, preservePath, redirectCode,
    sslEnabled, certificateId, sslForceHttps, enabled, blockExploits,
  ]);
  const requestClose = useDiscardGuard(
    snapshot,
    onClose,
    { title: t('form.discardConfirm'), confirmLabel: t('form.discard') },
    isSubmitting,
  );

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    setIsSubmitting(true);

    try {
      const domains = domainNames.split('\n').map((d) => d.trim()).filter(Boolean);
      if (domains.length === 0) {
        throw new Error(t('messages.domainRequired'));
      }

      const data: CreateRedirectHostRequest = {
        domain_names: domains,
        forward_scheme: forwardScheme,
        forward_domain_name: forwardDomainName,
        forward_path: forwardPath || undefined,
        preserve_path: preservePath,
        redirect_code: redirectCode,
        ssl_enabled: sslEnabled,
        certificate_id: sslEnabled && certificateId ? certificateId : undefined,
        ssl_force_https: sslForceHttps,
        enabled: enabled,
        block_exploits: blockExploits,
      };

      if (redirectHost) {
        await updateRedirectHost(redirectHost.id, data);
      } else {
        await createRedirectHost(data);
      }
      onSuccess();
    } catch (err) {
      setError(err instanceof Error ? err.message : t('messages.saveError'));
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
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
        title={redirectHost ? t('form.editTitle') : t('form.newTitle')}
        subtitle={redirectHost?.domain_names?.[0]}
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
            <Field label={<HelpLabel text={t('form.domainNames')} help="help.domainNames" />}>
              <Textarea
                value={domainNames}
                onChange={(e) => setDomainNames(e.target.value)}
                required
                rows={3}
                className="font-mono"
                placeholder={'example.com\nwww.example.com'}
              />
            </Field>
          </Section>

          <Section>
            <div className="grid gap-3 sm:grid-cols-[8.5rem_minmax(0,1fr)_11rem]">
              <Field label={<HelpLabel text={t('form.scheme')} help="help.scheme" />}>
                <Select value={forwardScheme} onChange={(e) => setForwardScheme(e.target.value)}>
                  <option value="auto">{t('form.schemeAuto')}</option>
                  <option value="http">HTTP</option>
                  <option value="https">HTTPS</option>
                </Select>
              </Field>
              <Field label={<HelpLabel text={t('form.targetDomain')} help="help.targetDomain" />}>
                <Input
                  value={forwardDomainName}
                  onChange={(e) => setForwardDomainName(e.target.value)}
                  required
                  placeholder="target.example.com"
                />
              </Field>
              <Field label={t('form.redirectCode')}>
                <Select value={redirectCode} onChange={(e) => setRedirectCode(Number(e.target.value))}>
                  <option value={301}>301 ({t('form.redirectCodePermanent')})</option>
                  <option value={302}>302 ({t('form.redirectCodeFound')})</option>
                  <option value={307}>307 ({t('form.redirectCodeTemporary')})</option>
                  <option value={308}>308 ({t('form.redirectCodePermanent')})</option>
                </Select>
              </Field>
            </div>
            <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_auto] sm:items-end">
              <Field label={<HelpLabel text={t('form.forwardPath')} help="help.forwardPath" />}>
                <Input value={forwardPath} onChange={(e) => setForwardPath(e.target.value)} placeholder="/optional/path" />
              </Field>
              {/* h-10 lines the box up with the path field next to it. */}
              <div className="flex h-10 items-center">
                <Checkbox
                  checked={preservePath}
                  onChange={(e) => setPreservePath(e.target.checked)}
                  label={<HelpLabel text={t('form.preservePath')} help="help.preservePath" />}
                />
              </div>
            </div>
          </Section>

          <Section title={t('form.sslConfig')}>
            <div className="flex flex-col gap-3">
              <Checkbox
                checked={sslEnabled}
                onChange={(e) => setSslEnabled(e.target.checked)}
                label={<HelpLabel text={t('form.enableSsl')} help="help.enableSsl" />}
              />
              {/* Indented under its checkbox (20px box + 10px gap). */}
              {sslEnabled && (
                <div className="ps-[30px]">
                  <Select
                    value={certificateId}
                    onChange={(e) => setCertificateId(e.target.value)}
                    aria-label={t('form.selectCertificate')}
                  >
                    <option value="">{t('form.selectCertificate')}</option>
                    {certificates?.data?.map((cert) => (
                      <option key={cert.id} value={cert.id}>
                        {cert.domain_names?.join(', ')}
                      </option>
                    ))}
                  </Select>
                </div>
              )}
              <Checkbox
                checked={sslForceHttps}
                onChange={(e) => setSslForceHttps(e.target.checked)}
                disabled={!sslEnabled}
                label={<HelpLabel text={t('form.forceHttps')} help="help.forceHttps" />}
              />
            </div>
          </Section>

          <Section>
            <div className="flex flex-wrap gap-x-6 gap-y-3">
              <Checkbox checked={enabled} onChange={(e) => setEnabled(e.target.checked)} label={t('form.enabled')} />
              <Checkbox
                checked={blockExploits}
                onChange={(e) => setBlockExploits(e.target.checked)}
                label={<HelpLabel text={t('form.blockExploits')} help="help.blockExploits" />}
              />
            </div>
          </Section>
        </ModalBody>
        <ModalFooter>
          <Button onClick={onClose}>
            {t('form.cancel')}
          </Button>
          <Button type="submit" variant="primary" loading={isSubmitting}>
            {isSubmitting ? t('form.saving') : redirectHost ? t('common:buttons.save') : t('form.create')}
          </Button>
        </ModalFooter>
      </form>
    </ModalShell>
  );
}
