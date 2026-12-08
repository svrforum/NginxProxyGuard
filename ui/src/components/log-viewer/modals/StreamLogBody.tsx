import { useTranslation } from 'react-i18next';
import type { Log } from '../../../types/log';
import { formatBytes } from '../utils';
import { StatusCodeBadge } from '../badges';
import { Section } from '../../ui';
import { DetailGrid, DetailItem } from './DetailParts';

// The values nginx's stream $status takes. Same numbers as HTTP, different
// meanings, so each gets a line of its own.
const STREAM_STATUSES = new Set([200, 400, 403, 500, 502, 503]);

// Stream-log body: one TCP/UDP connection to a stream host (#392). The host
// and port sit in the summary; there is no URI, user agent or block reason.
export function StreamLogBody({ log }: { log: Log }) {
  const { t } = useTranslation('logs');
  const protocol = log.request_protocol || log.request_method;
  const code = log.status_code;
  const upstreams = (log.upstream_addr || '').split(',').map((p) => p.trim()).filter(Boolean);

  return (
    <>
      <Section>
        <DetailGrid>
          <DetailItem label={t('detail.protocol')} mono>
            {protocol || '-'}
          </DetailItem>
          <DetailItem label={t('detail.status')}>
            <span className="flex flex-wrap items-center gap-2">
              {code != null ? <StatusCodeBadge code={code} /> : '-'}
              {code != null && STREAM_STATUSES.has(code) && (
                <span className="text-caption text-fg-muted">{t(`detail.streamStatus.${code}`)}</span>
              )}
            </span>
          </DetailItem>
          <DetailItem label={t('detail.sentBytes')} className="tabular-nums">
            {log.body_bytes_sent != null ? formatBytes(log.body_bytes_sent) : '-'}
          </DetailItem>
          <DetailItem label={t('detail.duration')} className="tabular-nums">
            {log.request_time != null ? `${log.request_time.toFixed(3)}s` : '-'}
          </DetailItem>
        </DetailGrid>
      </Section>
      <Section level={4} title={t('detail.upstream')}>
        {upstreams.length > 1 ? (
          // nginx tried more than one backend; the last one is where the session ended.
          <ol className="space-y-1 font-mono text-caption text-fg">
            {upstreams.map((addr, idx) => (
              <li key={idx} className="flex items-center gap-2">
                <span className="min-w-[1.5rem] text-fg-subtle">{idx + 1}.</span>
                <span className="wrap-anywhere">{addr}</span>
              </li>
            ))}
          </ol>
        ) : (
          <dl>
            <DetailItem label={t('detail.upstreamFinal')} mono copy={upstreams[0]}>
              {upstreams[0] || '-'}
            </DetailItem>
          </dl>
        )}
      </Section>
    </>
  );
}
