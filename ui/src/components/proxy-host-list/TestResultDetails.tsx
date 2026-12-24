import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { HelpTip } from '../common/HelpTip';
import type { ProxyHost, ProxyHostTestResult } from '../../types/proxy-host';
import { DetailRow } from './TestResultSummary';
import { DATE, formatDateTime } from '../../utils/dateTime';
import { Badge, EmptyState, IconBox, IconLock, Notice, Section } from '../ui';

// SSL Tab
export function SSLTab({ result }: { result: ProxyHostTestResult }) {
  const { t } = useTranslation('proxyHost');
  const ssl = result.ssl;

  if (!ssl?.enabled) {
    return (
      <Section>
        <EmptyState icon={<IconLock />} title={t('test.sslNotEnabled')} className="py-6" />
      </Section>
    );
  }

  return (
    <>
      <Notice tone={ssl.valid ? 'success' : 'danger'}>
        <p className="font-semibold">{ssl.valid ? t('test.validCert') : t('test.invalidCert')}</p>
        {ssl.error && <p className="mt-0.5 break-words">{ssl.error}</p>}
      </Notice>

      <Section>
        <table className="w-full">
          <tbody className="divide-y divide-subtle">
            <DetailRow label={t('test.sslDetails.protocol')} value={ssl.protocol} help={t('test.help.sslDetails.protocol')} />
            <DetailRow label={t('test.sslDetails.cipherSuite')} value={ssl.cipher} help={t('test.help.sslDetails.cipherSuite')} />
            <DetailRow label={t('test.sslDetails.subject')} value={ssl.subject} />
            <DetailRow label={t('test.sslDetails.issuer')} value={ssl.issuer} />
            <DetailRow label={t('test.sslDetails.validFrom')} value={ssl.not_before ? formatDateTime(ssl.not_before, DATE) : undefined} help={t('test.help.sslDetails.validity')} />
            <DetailRow label={t('test.sslDetails.validUntil')} value={ssl.not_after ? formatDateTime(ssl.not_after, DATE) : undefined} />
            <DetailRow
              label={t('test.sslDetails.daysRemaining')}
              value={ssl.days_remaining?.toString()}
              highlight={ssl.days_remaining !== undefined && ssl.days_remaining < 30 ? 'warning' : undefined}
              help={t('test.help.sslDetails.daysRemaining')}
            />
          </tbody>
        </table>
      </Section>
    </>
  );
}

function KeyValue({ label, help, children }: { label: string; help?: string; children: ReactNode }) {
  return (
    <div className="flex min-w-0 items-center justify-between gap-3 rounded-control-sm bg-well px-3 py-2.5">
      <div className="flex min-w-0 items-center gap-1 text-sm text-fg-muted">
        <span className="min-w-0">{label}</span>
        {help && <HelpTip content={help} />}
      </div>
      <span className="font-semibold text-fg tabular-nums">{children}</span>
    </div>
  );
}

// HTTP Tab
export function HTTPTab({ result, host }: { result: ProxyHostTestResult; host: ProxyHost }) {
  const { t } = useTranslation('proxyHost');
  const http = result.http;

  return (
    <>
      <Section title={t('test.http.protocolInfo')}>
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <KeyValue label={t('test.http.detectedProtocol')} help={t('test.help.protocol')}>
            {http?.protocol || t('common:status.unknown')}
          </KeyValue>
          <KeyValue label={t('test.responseTime')} help={t('test.help.responseTime')}>
            {result.response_time_ms}ms
          </KeyValue>
        </div>
      </Section>

      <Section title={t('test.http.versionSupport')}>
        <div className="flex flex-col gap-2">
          <VersionRow
            badge="H2"
            title="HTTP/2"
            help={t('test.help.http.http2')}
            description={t('test.http.multiplexing')}
            enabled={http?.http2_enabled}
            configured={host.ssl_http2}
          />
          <VersionRow
            badge="H3"
            title="HTTP/3 (QUIC)"
            help={t('test.help.http.http3')}
            description={t('test.http.quic')}
            enabled={http?.http3_enabled}
            configured={host.ssl_http3}
          />
        </div>
      </Section>

      {http?.alt_svc_header && (
        <Section
          title={
            <span className="inline-flex items-center gap-1">
              {t('test.http.altSvc')}
              <HelpTip content={t('test.help.http.altSvc')} />
            </span>
          }
        >
          <code className="block rounded-control-sm bg-well p-3 font-mono text-caption break-all text-fg-muted">
            {http.alt_svc_header}
          </code>
          <p className="text-caption text-fg-subtle">{t('test.http.altSvcDesc')}</p>
        </Section>
      )}
    </>
  );
}

function VersionRow({
  badge,
  title,
  help,
  description,
  enabled,
  configured,
}: {
  badge: string;
  title: string;
  help: string;
  description: string;
  enabled?: boolean;
  configured?: boolean;
}) {
  return (
    <div className="flex items-center justify-between gap-3 rounded-control-sm bg-well px-3 py-2.5">
      <div className="flex min-w-0 items-center gap-3">
        <span aria-hidden="true" className="grid size-8 shrink-0 place-items-center rounded-full bg-surface text-micro text-fg-muted">
          {badge}
        </span>
        <div className="min-w-0">
          <div className="flex items-center gap-1">
            <p className="font-semibold text-fg">{title}</p>
            <HelpTip content={help} />
          </div>
          <p className="text-caption text-fg-subtle">{description}</p>
        </div>
      </div>
      <StatusBadge enabled={enabled} configured={configured} />
    </div>
  );
}

function StatusBadge({ enabled, configured }: { enabled?: boolean; configured?: boolean }) {
  const { t } = useTranslation('proxyHost');
  if (enabled) {
    return <Badge tone="success">{t('common:status.on')}</Badge>;
  }
  if (configured && !enabled) {
    return <Badge tone="warning">{t('test.notDetected')}</Badge>;
  }
  return <Badge>{t('test.disabled')}</Badge>;
}

// Cache Tab
export function CacheTab({ result, host }: { result: ProxyHostTestResult; host: ProxyHost }) {
  const { t } = useTranslation('proxyHost');
  const cache = result.cache;

  return (
    <>
      <Section>
        <div className="flex items-center gap-3">
          <span
            aria-hidden="true"
            className={`grid size-10 shrink-0 place-items-center rounded-full ${cache?.cache_status ? 'bg-success-subtle text-success' : 'bg-well text-fg-subtle'}`}
          >
            <IconBox size={20} />
          </span>
          <div className="min-w-0">
            <div className="flex items-center gap-1">
              <h3 className={`font-semibold ${cache?.cache_status ? 'text-success' : 'text-fg'}`}>
                {cache?.cache_status ? `${t('test.cache.status')} ${cache.cache_status}` : t('test.cache.noStatus')}
              </h3>
              <HelpTip content={t('test.help.cache.status')} />
            </div>
            <p className="text-sm text-fg-subtle">{host.cache_enabled ? t('test.cache.enabled') : t('test.cache.disabled')}</p>
          </div>
        </div>
      </Section>

      <Section
        title={
          <span className="inline-flex items-center gap-1">
            {t('test.cache.headers')}
            <HelpTip content={t('test.help.cache.control')} />
          </span>
        }
      >
        <table className="w-full">
          <tbody className="divide-y divide-subtle">
            <DetailRow label="X-Cache-Status" value={cache?.cache_status} description={t('test.cache.desc.cacheStatus')} />
            <DetailRow label="Cache-Control" value={cache?.cache_control} description={t('test.cache.desc.cacheControl')} />
            <DetailRow label="Expires" value={cache?.expires} description={t('test.cache.desc.expires')} />
            <DetailRow label="ETag" value={cache?.etag} description={t('test.cache.desc.etag')} />
            <DetailRow label="Last-Modified" value={cache?.last_modified} description={t('test.cache.desc.lastModified')} />
          </tbody>
        </table>
      </Section>

      <Section title={t('test.cache.legend')}>
        <dl className="grid grid-cols-1 gap-x-4 gap-y-1.5 text-caption sm:grid-cols-2">
          {[
            ['HIT', t('test.cache.hit')],
            ['MISS', t('test.cache.miss')],
            ['EXPIRED', t('test.cache.expired')],
            ['BYPASS', t('test.cache.bypass')],
          ].map(([term, meaning]) => (
            <div key={term} className="flex gap-1.5">
              <dt className="font-mono font-semibold text-fg">{term}</dt>
              <dd className="text-fg-muted">- {meaning}</dd>
            </div>
          ))}
        </dl>
      </Section>
    </>
  );
}
