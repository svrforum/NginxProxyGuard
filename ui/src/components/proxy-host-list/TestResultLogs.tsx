import { useTranslation } from 'react-i18next';
import { HelpTip } from '../common/HelpTip';
import type { ProxyHostTestResult } from '../../types/proxy-host';
import { Badge, IconCheck, IconX, Meter, Notice, Section, cx } from '../ui';

// Security Tab
export function SecurityTab({ result }: { result: ProxyHostTestResult }) {
  const { t } = useTranslation(['proxyHost', 'common']);
  const sec = result.security;

  const headers = [
    { name: 'HSTS', value: sec?.hsts_value, enabled: sec?.hsts, description: t('test.security.desc.hsts') },
    { name: 'X-Frame-Options', value: sec?.x_frame_options, enabled: !!sec?.x_frame_options, description: t('test.security.desc.xframe') },
    { name: 'X-Content-Type-Options', value: sec?.x_content_type_options, enabled: !!sec?.x_content_type_options, description: t('test.security.desc.xcontent') },
    { name: 'X-XSS-Protection', value: sec?.xss_protection, enabled: !!sec?.xss_protection, description: t('test.security.desc.xxss') },
    { name: 'Referrer-Policy', value: sec?.referrer_policy, enabled: !!sec?.referrer_policy, description: t('test.security.desc.referrer') },
    { name: 'Permissions-Policy', value: sec?.permissions_policy, enabled: !!sec?.permissions_policy, description: t('test.security.desc.permissions') },
    { name: 'Content-Security-Policy', value: sec?.content_security_policy, enabled: !!sec?.content_security_policy, description: t('test.security.desc.csp') },
  ];

  const enabledCount = headers.filter(h => h.enabled).length;
  // Same thresholds as before: 5+ fine, 3–4 worth a look, fewer is a problem.
  const tone = enabledCount >= 5 ? 'accent' : enabledCount >= 3 ? 'warning' : 'danger';

  return (
    <>
      <Section>
        <Meter
          label={
            <span className="inline-flex items-center gap-1">
              {t('test.security.score')}
              <HelpTip content={t('test.help.security.score')} />
            </span>
          }
          value={(enabledCount / headers.length) * 100}
          valueText={`${enabledCount}/${headers.length}`}
          tone={tone}
        />
      </Section>

      {sec?.server_header && (
        <Notice tone="warning">
          <div className="flex items-center gap-1">
            <p className="font-semibold">{t('test.security.serverExposed')}</p>
            <HelpTip content={t('test.help.security.server')} />
          </div>
          <p className="mt-0.5 font-mono text-caption break-all">Server: {sec.server_header}</p>
          <p className="mt-1 text-caption">{t('test.security.hideServer')}</p>
        </Notice>
      )}

      <Section title={t('test.security.headers')}>
        <ul className="flex flex-col divide-y divide-subtle">
          {headers.map(header => (
            <li key={header.name} className="py-3 first:pt-0 last:pb-0">
              <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
                <div className="flex min-w-0 items-center gap-2">
                  {header.enabled ? (
                    <IconCheck size={16} label={t('common:status.enabled')} className="text-success" />
                  ) : (
                    <IconX size={16} label={t('common:status.disabled')} className="text-fg-subtle" />
                  )}
                  <span className={cx('font-semibold break-all', header.enabled ? 'text-fg' : 'text-fg-subtle')}>{header.name}</span>
                </div>
                {/* The description is shown here, so the name needs no "?" repeating it. */}
                <span className="text-caption text-fg-subtle">{header.description}</span>
              </div>
              {header.value && (
                <code className="mt-2 block rounded-control-sm bg-well p-2 font-mono text-caption break-all text-fg-muted">
                  {header.value}
                </code>
              )}
            </li>
          ))}
        </ul>
      </Section>
    </>
  );
}

// Headers Tab
export function HeadersTab({ result }: { result: ProxyHostTestResult }) {
  const { t } = useTranslation('proxyHost');
  const headers = result.headers || {};
  const entries = Object.entries(headers).sort((a, b) => a[0].localeCompare(b[0]));

  return (
    <Section
      title={t('test.headers.response')}
      action={
        <Badge className="tabular-nums">
          {t('test.headers.total', { count: entries.length })}
        </Badge>
      }
    >
      {entries.length === 0 ? (
        <p className="py-4 text-center text-sm text-fg-subtle">{t('test.headers.none')}</p>
      ) : (
        <dl className="flex max-h-96 flex-col divide-y divide-subtle overflow-auto">
          {entries.map(([key, value]) => (
            <div key={key} className="flex flex-col gap-0.5 py-2 sm:flex-row sm:items-start sm:gap-4">
              <dt className="shrink-0 font-mono text-sm font-medium text-fg sm:w-52 sm:break-all">{key}</dt>
              <dd className="min-w-0 font-mono text-sm break-all text-fg-muted">{value}</dd>
            </div>
          ))}
        </dl>
      )}
    </Section>
  );
}
