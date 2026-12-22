import { memo, type KeyboardEvent, type MouseEvent } from 'react';
import { useTranslation } from 'react-i18next';
import type { Log } from '../../types/log';
import { formatBytes, isUnrecordedBlock } from './utils';
import { formatLogTime } from '../../utils/logTime';
import { StatusCodeBadge, BlockReasonBadge, MethodBadge, GeoIPBadge, BannedIPBadge } from './badges';
import type { AccessColumnKey } from './hooks/useColumnVisibility';
import { Badge, cx, type BadgeTone } from '../ui';

interface LogRowTypedProps {
  log: Log;
  logType?: 'access' | 'error' | 'modsec' | 'stream';
  onClick: () => void;
  // Fired when the user clicks the client IP cell. The handler is expected to apply
  // a "filter by this IP" — clicking the IP never opens the detail modal.
  onClientIPClick?: (ip: string) => void;
  // When omitted, every column renders. Only used for access logs.
  visibleColumns?: Set<AccessColumnKey>;
}

// Splits Nginx's comma-separated $upstream_addr / $upstream_status into trimmed parts.
// Empty and literal "-" entries (per-attempt placeholders for unreached upstreams) are kept
// so the retry count stays accurate.
function splitUpstream(value?: string): string[] {
  if (!value) return [];
  return value.split(',').map((part) => part.trim()).filter(Boolean);
}

// Cell styles shared by every log type. Rows keep one line: long values are cut
// and the full value is in the title and the detail dialog.
// The time cell sticks to the start of the table's scroll box, so it keeps the row's background.
const timeCell =
  'sticky start-0 z-[1] whitespace-nowrap bg-surface text-caption tabular-nums text-fg-muted group-hover:bg-hover group-focus-visible:bg-hover';
const numCell = 'whitespace-nowrap text-end text-caption tabular-nums text-fg-muted';
const monoCell = 'truncate font-mono text-caption';
const rowClass = 'group cursor-pointer outline-none hover:bg-hover focus-visible:bg-hover';

const severityTones: Record<string, BadgeTone> = {
  emerg: 'danger',
  alert: 'danger',
  crit: 'danger',
  error: 'danger',
  warn: 'warning',
};

export const LogRowTyped = memo(function LogRowTyped({ log, logType, onClick, onClientIPClick, visibleColumns }: LogRowTypedProps) {
  const { t, i18n } = useTranslation('logs');

  const formatTime = (time: string) => formatLogTime(time, i18n.language);

  const handleIPClick = (e: MouseEvent) => {
    if (!onClientIPClick || !log.client_ip) return;
    // Row has its own onClick that opens the detail modal; the IP click is a separate
    // affordance ("filter by this IP"), so swallow propagation.
    e.stopPropagation();
    onClientIPClick(log.client_ip);
  };

  // The row opens the detail dialog from the keyboard too (Enter or Space on the focused row).
  const rowProps = {
    className: rowClass,
    onClick,
    tabIndex: 0,
    onKeyDown: (e: KeyboardEvent<HTMLTableRowElement>) => {
      if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) {
        e.preventDefault();
        onClick();
      }
    },
  };

  const ipCell = log.client_ip && onClientIPClick ? (
    <button
      type="button"
      onClick={handleIPClick}
      title={t('table.filterByIP', { ip: log.client_ip })}
      // As wide as the address, not the cell: the rest of the cell opens the detail like the rest of the row.
      className="-mx-1 inline-flex max-w-[calc(100%+0.5rem)] min-w-0 rounded-control-sm px-1 text-start align-middle hover:bg-control-hover"
    >
      <BannedIPBadge ip={log.client_ip} isBanned={log.is_banned} />
    </button>
  ) : (
    <BannedIPBadge ip={log.client_ip} isBanned={log.is_banned} />
  );

  const upstreamCell = (parts: string[]) => {
    const finalUpstream = parts[parts.length - 1];
    const retryCount = parts.length > 1 ? parts.length - 1 : 0;
    if (!finalUpstream) return null;
    return (
      <span className="flex min-w-0 items-center gap-1.5">
        <span className={`${monoCell} min-w-0 text-fg-muted`}>{finalUpstream}</span>
        {retryCount > 0 && (
          <Badge tone="warning" aria-label={t('table.upstreamRetry', { count: retryCount })}>
            ↻{retryCount}
          </Badge>
        )}
      </span>
    );
  };

  if (logType === 'access') {
    const upstreamParts = splitUpstream(log.upstream_addr);
    const retryCount = upstreamParts.length > 1 ? upstreamParts.length - 1 : 0;
    const upstreamTooltip = retryCount > 0
      ? `${t('table.upstreamRetryPath')}: ${upstreamParts.join(' → ')}`
      : upstreamParts[upstreamParts.length - 1];
    // `visibleColumns === undefined` means "show everything" — used by callers that
    // haven't opted into per-column control (e.g. the related-logs modal).
    const show = (key: AccessColumnKey) => !visibleColumns || visibleColumns.has(key);
    const statusBadge = log.status_code ? <StatusCodeBadge code={log.status_code} /> : null;
    const blockBadge = isUnrecordedBlock(log) ? (
      <Badge tone="danger" title={t('reasons.unrecordedHint')}>
        <span className="truncate">{t('reasons.unrecorded')}</span>
      </Badge>
    ) : (
      <BlockReasonBadge reason={log.block_reason} category={log.bot_category} />
    );
    return (
      <tr {...rowProps}>
        {show('time') && (
          <td className={timeCell}>
            {formatTime(log.timestamp)}
            {/* On a phone the status columns are past the edge of the table; the time column stays in view. */}
            <span className="mt-1 flex items-center gap-1 sm:hidden">
              {show('status') && statusBadge}
              {show('block') && blockBadge}
            </span>
          </td>
        )}
        {show('host') && (
          <td className="truncate font-medium" title={log.host}>
            {log.host || '-'}
          </td>
        )}
        {show('ip') && <td className="overflow-hidden">{ipCell}</td>}
        {show('country') && (
          <td className="overflow-hidden whitespace-nowrap">
            <GeoIPBadge log={log} />
          </td>
        )}
        {show('method') && (
          <td className="overflow-hidden whitespace-nowrap">
            {log.request_method && <MethodBadge method={log.request_method} />}
          </td>
        )}
        {show('uri') && (
          <td className={monoCell} title={log.request_uri}>
            {log.request_uri || '-'}
          </td>
        )}
        {show('status') && (
          <td className={cx('overflow-hidden whitespace-nowrap', show('time') && 'max-sm:hidden')}>{statusBadge}</td>
        )}
        {show('block') && (
          <td className={cx('overflow-hidden', show('time') && 'max-sm:hidden')}>{blockBadge}</td>
        )}
        {show('size') && (
          <td className={numCell}>{log.body_bytes_sent ? formatBytes(log.body_bytes_sent) : '-'}</td>
        )}
        {show('responseTime') && (
          <td className={numCell}>{log.request_time ? `${log.request_time.toFixed(3)}s` : '-'}</td>
        )}
        {show('upstream') && (
          <td className="overflow-hidden" title={upstreamTooltip}>
            {upstreamCell(upstreamParts) ?? (
              <span className="text-caption text-fg-subtle">{t('table.upstreamDirect')}</span>
            )}
          </td>
        )}
        {show('userAgent') && (
          <td className="truncate text-caption text-fg-muted" title={log.http_user_agent || '-'}>
            {log.http_user_agent || '-'}
          </td>
        )}
      </tr>
    );
  }

  if (logType === 'modsec') {
    const action =
      log.action_taken === 'excluded'
        ? { tone: 'neutral' as const, label: t('table.logType.pass') }
        : log.action_taken === 'blocked'
          ? { tone: 'danger' as const, label: t('table.logType.blocked') }
          : {
              tone: 'warning' as const,
              label: !log.action_taken || log.action_taken === 'logged' ? t('table.logType.logged') : log.action_taken,
            };
    return (
      <tr {...rowProps}>
        <td className={timeCell}>{formatTime(log.timestamp)}</td>
        <td className="truncate font-medium" title={log.host}>
          {log.host || '-'}
        </td>
        <td className="overflow-hidden">{ipCell}</td>
        <td className="whitespace-nowrap">
          <GeoIPBadge log={log} />
        </td>
        <td className={`${monoCell} tabular-nums`}>{log.rule_id || '-'}</td>
        <td className="truncate" title={log.rule_message}>
          {log.rule_message || '-'}
        </td>
        <td className={`${monoCell} text-fg-muted`} title={log.request_uri}>
          {log.request_uri || '-'}
        </td>
        <td className="overflow-hidden">
          <Badge tone={action.tone} title={action.label}>
            <span className="truncate">{action.label}</span>
          </Badge>
        </td>
      </tr>
    );
  }

  if (logType === 'error') {
    const severity = log.severity || 'error';
    return (
      <tr {...rowProps}>
        <td className={timeCell}>{formatTime(log.timestamp)}</td>
        <td className="whitespace-nowrap">
          <Badge tone={severityTones[severity] ?? 'neutral'}>{severity}</Badge>
        </td>
        <td className="overflow-hidden">{ipCell}</td>
        <td className="truncate" title={log.error_message}>
          {log.error_message || '-'}
        </td>
      </tr>
    );
  }

  // One TCP/UDP connection to a stream host (#392). request_method carries the
  // transport, server_port the port it arrived on; there is no URI or user agent.
  if (logType === 'stream') {
    const upstreamParts = splitUpstream(log.upstream_addr);
    const retryCount = upstreamParts.length > 1 ? upstreamParts.length - 1 : 0;
    const port = log.server_port != null ? `:${log.server_port}` : '';
    return (
      <tr {...rowProps}>
        <td className={timeCell}>{formatTime(log.timestamp)}</td>
        <td className="truncate" title={`${log.host || '-'}${port && ` ${port}`}`}>
          <span className="font-medium">{log.host || '-'}</span>
          {port && <span className="ms-1 font-mono text-caption text-fg-subtle">{port}</span>}
        </td>
        <td className="whitespace-nowrap font-mono text-caption font-semibold">
          {log.request_method || <span className="text-fg-subtle">-</span>}
        </td>
        <td className="overflow-hidden">
          <div className="flex min-w-0 items-center gap-2">
            <div className="min-w-0 flex-1">{ipCell}</div>
            {log.geo_country_code && log.geo_country_code !== '--' && (
              <span className="shrink-0">
                <GeoIPBadge log={log} />
              </span>
            )}
          </div>
        </td>
        <td className="whitespace-nowrap">
          {log.status_code != null ? <StatusCodeBadge code={log.status_code} /> : <span className="text-fg-subtle">-</span>}
        </td>
        <td className={numCell}>{log.body_bytes_sent != null ? formatBytes(log.body_bytes_sent) : '-'}</td>
        <td className={numCell}>{log.request_time != null ? `${log.request_time.toFixed(2)}s` : '-'}</td>
        <td
          className="overflow-hidden"
          title={retryCount > 0 ? `${t('table.upstreamRetryPath')}: ${upstreamParts.join(' → ')}` : upstreamParts[upstreamParts.length - 1]}
        >
          {upstreamCell(upstreamParts) ?? '-'}
        </td>
      </tr>
    );
  }

  return null;
});
