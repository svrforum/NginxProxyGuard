import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { HelpTip } from '../common/HelpTip';
import type { ProxyHost, ProxyHostTestResult } from '../../types/proxy-host';
import { formatDateTime } from '../../utils/dateTime';
import { IconAlert, IconCheck, IconX, Notice, Section, cx } from '../ui';

type Tone = 'good' | 'warning' | 'bad' | 'neutral';

// Pass/fail headline: the tone carries the result, the words say it.
function ResultBanner({ success, detail }: { success: boolean; detail: ReactNode }) {
  const { t } = useTranslation('proxyHost');
  return (
    <Notice tone={success ? 'success' : 'danger'} icon={success ? <IconCheck /> : <IconX />}>
      <p className="font-semibold">{success ? t('test.passed') : t('test.failed')}</p>
      <p className="mt-0.5 break-words">{detail}</p>
    </Notice>
  );
}

function TestedAt({ at }: { at: string }) {
  const { t } = useTranslation('proxyHost');
  return (
    <p className="text-end text-caption text-fg-subtle tabular-nums">
      {t('test.testedAt')}: {formatDateTime(at)}
    </p>
  );
}

// Summary Tab
export function SummaryTab({ result, host }: { result: ProxyHostTestResult; host: ProxyHost }) {
  const { t } = useTranslation('proxyHost');
  if (host.proxy_type === 'stream') {
    const stream = result.stream;
    return (
      <>
        <ResultBanner success={result.success} detail={result.error || `${t('test.responseTime')}: ${result.response_time_ms}ms`} />

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 md:grid-cols-4">
          <ResultTile label={t('test.protocol')} value={(stream?.protocol || host.stream_protocol || 'tcp').toUpperCase()} status="neutral" />
          <ResultTile
            label={t('test.stream.listener')}
            value={stream?.target_address || `${host.stream_listen_host || '*'}:${host.stream_listen_port || '?'}`}
            status={result.success ? 'good' : 'bad'}
          />
          <ResultTile
            label={t('test.stream.upstream')}
            value={stream?.upstream_address || `${host.forward_host}:${host.forward_port}`}
            status="neutral"
          />
          <ResultTile label={t('test.responseTime')} value={`${result.response_time_ms}ms`} status={result.success ? 'good' : 'bad'} />
        </div>

        <Section title={t('test.featureVerification')}>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            <FeatureCheck label={t('form.stream.tlsMode.passthrough')} configured={!!host.stream_ssl_preread} detected={!!stream?.ssl_preread} />
            <FeatureCheck label={t('form.basic.streamAcceptProxyProtocol')} configured={!!host.stream_accept_proxy_protocol} detected={!!stream?.proxy_protocol_in} />
            <FeatureCheck label={t('form.basic.streamSendProxyProtocol')} configured={!!host.stream_send_proxy_protocol} detected={!!stream?.proxy_protocol_out} />
            <FeatureCheck label={(host.stream_protocol || 'tcp').toUpperCase()} configured detected={!!stream?.protocol} />
          </div>
        </Section>

        <TestedAt at={result.tested_at} />
      </>
    );
  }
  return (
    <>
      <ResultBanner
        success={result.success}
        detail={result.error || `${t('test.responseTime')}: ${result.response_time_ms}ms • ${t('test.statusCode')}: ${result.status_code}`}
      />

      {host.maintenance_enabled && <Notice tone="warning">{t('test.maintenanceNote')}</Notice>}

      {result.via_nginx && (
        <Notice tone="warning">
          <p>{t('test.viaNginx')}</p>
          {result.public_url_error && <p className="mt-1 font-mono text-caption break-all">{result.public_url_error}</p>}
        </Notice>
      )}

      {/* Quick Stats */}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <ResultTile
          label={t('test.responseTime')}
          value={`${result.response_time_ms}ms`}
          status={result.response_time_ms < 500 ? 'good' : result.response_time_ms < 2000 ? 'warning' : 'bad'}
          help={t('test.help.responseTime')}
        />
        <ResultTile
          label={t('test.statusCode')}
          value={result.status_code?.toString() || '-'}
          status={result.status_code && result.status_code < 400 ? 'good' : 'bad'}
          help={t('test.help.statusCode')}
        />
        <ResultTile
          label={t('test.protocol')}
          value={result.http?.protocol || '-'}
          status={result.http?.http2_enabled ? 'good' : 'warning'}
          help={t('test.help.protocol')}
        />
        <ResultTile
          label={t('test.ssl')}
          value={result.ssl?.enabled ? (result.ssl.valid ? t('test.valid') : t('test.invalid')) : t('test.disabled')}
          status={result.ssl?.enabled ? (result.ssl.valid ? 'good' : 'bad') : 'neutral'}
          help={t('test.help.ssl')}
        />
      </div>

      {/* Feature Check */}
      <Section title={t('test.featureVerification')}>
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
          <FeatureCheck label={t('test.tabs.ssl')} configured={host.ssl_enabled} detected={result.ssl?.enabled} />
          <FeatureCheck label="HTTP/2" configured={host.ssl_http2} detected={result.http?.http2_enabled} />
          <FeatureCheck label="HTTP/3 (QUIC)" configured={host.ssl_http3} detected={result.http?.http3_enabled} />
          <FeatureCheck label={t('test.tabs.cache')} configured={host.cache_enabled} detected={!!result.cache?.cache_status} />
          {/* Sent by the host or by nginx for all sites; the test cannot tell whether they were asked for. */}
          <FeatureCheck label="HSTS" detected={result.security?.hsts} />
          <FeatureCheck label="X-Frame-Options" detected={!!result.security?.x_frame_options} />
        </div>
      </Section>

      <TestedAt at={result.tested_at} />
    </>
  );
}

// A measured value. Numbers stay in the text colour unless they are a problem;
// a good result gets a check mark so it does not rest on colour.
const toneText: Record<Tone, string> = {
  good: 'text-fg',
  neutral: 'text-fg',
  warning: 'text-warning',
  bad: 'text-danger',
};

function ResultTile({ label, value, status, help }: { label: string; value: string; status: Tone; help?: string }) {
  return (
    <div className="surface flex min-w-0 flex-col gap-1 rounded-section bg-surface px-4 py-3.5">
      <div className="flex items-center gap-1 text-caption text-fg-muted">
        <span className="min-w-0">{label}</span>
        {help && <HelpTip content={help} />}
      </div>
      <p className={cx('flex items-center gap-1.5 text-title-2 break-all tabular-nums', toneText[status])}>
        {status === 'good' && <IconCheck size={18} className="text-success" />}
        {(status === 'warning' || status === 'bad') && <IconAlert size={18} />}
        <span className="min-w-0">{value}</span>
      </p>
    </div>
  );
}

function FeatureCheck({ label, configured, detected }: { label: string; configured?: boolean; detected?: boolean }) {
  const { t } = useTranslation(['proxyHost', 'common']);
  const missing = !!configured && !detected;
  return (
    <div className="flex min-h-10 items-center justify-between gap-3 rounded-control-sm bg-well px-3 py-2">
      <span className="min-w-0 text-sm text-fg">{label}</span>
      <span className="flex shrink-0 items-center gap-1.5">
        {missing && <span className="text-caption font-medium text-warning">{t('test.notDetected')}</span>}
        {/* Named for screen readers; the check and the cross differ in shape, not only colour. */}
        {detected ? (
          <IconCheck size={16} label={t('common:status.enabled')} className="text-success" />
        ) : (
          <IconX size={16} label={t('common:status.disabled')} className={missing ? 'text-warning' : 'text-fg-subtle'} />
        )}
      </span>
    </div>
  );
}

// Shared helper used by SSL/Cache tabs
export function DetailRow({ label, value, description, highlight, help }: { label: string; value?: string; description?: string; highlight?: 'warning'; help?: string }) {
  return (
    <tr>
      <td className="w-1/3 py-2.5 pe-4 align-top text-sm text-fg-subtle">
        <div className="flex items-center gap-1">
          {label}
          {help && <HelpTip content={help} />}
        </div>
      </td>
      <td className={cx('py-2.5 font-mono text-sm break-all', highlight === 'warning' ? 'text-warning' : 'text-fg')}>
        {value || <span className="text-fg-subtle">-</span>}
        {description && <span className="mt-0.5 block font-sans text-caption text-fg-subtle">{description}</span>}
      </td>
    </tr>
  );
}
