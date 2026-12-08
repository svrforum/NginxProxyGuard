import React, { useState, useMemo, useId } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import { fetchLogs } from '../../../api/logs';
import type { LogFilter } from '../../../types/log';
import { StatusCodeBadge, MethodBadge } from '../badges';
import { ModalShell } from '../../common/ModalShell';
import { DataTable, EmptyState, IconLogs, ModalBody, ModalHeader, Section, Spinner, cx } from '../../ui';
import { formatLogTime } from '../../../utils/logTime';
import { DetailGrid, DetailItem } from './DetailParts';

interface RelatedLogsModalProps {
  clientIp?: string;
  requestUri?: string;
  timestamp: string;
  host?: string;
  userAgent?: string;
  onClose: () => void;
}

export function RelatedLogsModal({ clientIp, requestUri, timestamp, host, userAgent, onClose }: RelatedLogsModalProps) {
  const { t, i18n } = useTranslation('logs');
  const titleId = useId();
  const [expandedLogId, setExpandedLogId] = useState<string | null>(null);

  // Calculate time range (+/- 5 seconds)
  const timeRange = useMemo(() => {
    const time = new Date(timestamp).getTime();
    return {
      start_time: new Date(time - 5000).toISOString(),
      end_time: new Date(time + 5000).toISOString()
    };
  }, [timestamp]);

  const filter: LogFilter = {
    log_type: 'access',
    client_ip: clientIp,
    uri: requestUri,
    ...timeRange
  };

  const { data, isLoading } = useQuery({
    queryKey: ['related-logs', clientIp, requestUri, timestamp],
    queryFn: () => fetchLogs(1, 50, filter),
  });

  const displayUserAgent = (userAgent && userAgent !== '-')
    ? userAgent
    : (data?.data && data.data.length > 0 ? data.data[0].http_user_agent : '-');

  const toggle = (id: string) => setExpandedLogId(expandedLogId === id ? null : id);

  return (
    <ModalShell isOpen onClose={onClose} panelClassName="max-w-5xl" bodyScroll labelledById={titleId}>
      <ModalHeader
        title={t('detail.relatedLogsTitle', 'Related Access Logs')}
        titleId={titleId}
        onClose={onClose}
        closeLabel={t('common:buttons.close')}
      />
      <ModalBody>
        <Section>
          <DetailGrid columns="sm:grid-cols-3">
            <DetailItem label={t('filters.clientIp')} mono>{clientIp || '-'}</DetailItem>
            <DetailItem label={t('detail.host')} mono>{host || '-'}</DetailItem>
            <DetailItem label={t('filters.uri')} mono className="col-span-2 sm:col-span-1">{requestUri || '-'}</DetailItem>
            <DetailItem label={t('filters.startDate')} className="tabular-nums">{formatLogTime(timeRange.start_time, i18n.language)}</DetailItem>
            <DetailItem label={t('filters.endDate')} className="tabular-nums">{formatLogTime(timeRange.end_time, i18n.language)}</DetailItem>
            <DetailItem label={t('detail.userAgent')} className="col-span-2 sm:col-span-1">
              <span className="block truncate" title={displayUserAgent}>{displayUserAgent || '-'}</span>
            </DetailItem>
          </DetailGrid>
        </Section>

        <Section className="px-0 py-2">
          {isLoading ? (
            <EmptyState icon={<Spinner />} title={t('table.loading')} />
          ) : !data?.data || data.data.length === 0 ? (
            <EmptyState icon={<IconLogs />} title={t('table.noLogs')} />
          ) : (
            <DataTable dense className="min-w-[720px] table-fixed" wrapperClassName="px-5">
              <colgroup>
                <col className="w-[168px]" />
                <col className="w-[150px]" />
                <col className="w-[84px]" />
                <col />
                <col className="w-[76px]" />
                <col className="w-[180px]" />
              </colgroup>
              <thead>
                <tr>
                  <th className="whitespace-nowrap pt-3">{t('table.columns.time')}</th>
                  <th className="whitespace-nowrap pt-3">{t('table.columns.host')}</th>
                  <th className="whitespace-nowrap pt-3">{t('table.columns.method')}</th>
                  <th className="whitespace-nowrap pt-3">{t('table.columns.path')}</th>
                  <th className="whitespace-nowrap pt-3">{t('table.columns.status')}</th>
                  <th className="whitespace-nowrap pt-3">{t('table.columns.userAgent')}</th>
                </tr>
              </thead>
              <tbody>
                {data.data.map((log) => (
                  <React.Fragment key={log.id}>
                    <tr
                      tabIndex={0}
                      aria-expanded={expandedLogId === log.id}
                      className={cx(
                        'cursor-pointer outline-none hover:bg-hover focus-visible:bg-hover',
                        expandedLogId === log.id && 'bg-hover',
                      )}
                      onClick={() => toggle(log.id)}
                      onKeyDown={(e) => {
                        if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) {
                          e.preventDefault();
                          toggle(log.id);
                        }
                      }}
                    >
                      <td className="whitespace-nowrap text-caption tabular-nums text-fg-muted">
                        {formatLogTime(log.timestamp, i18n.language)}
                      </td>
                      <td className="truncate text-caption" title={log.host}>{log.host}</td>
                      <td>{log.request_method && <MethodBadge method={log.request_method} />}</td>
                      <td className="truncate font-mono text-caption" title={log.request_uri}>{log.request_uri}</td>
                      <td>{log.status_code && <StatusCodeBadge code={log.status_code} />}</td>
                      <td className="truncate text-caption text-fg-muted" title={log.http_user_agent}>
                        {log.http_user_agent || '-'}
                      </td>
                    </tr>
                    {expandedLogId === log.id && (
                      <tr>
                        <td colSpan={6} className="bg-hover">
                          {log.raw_log ? (
                            <div>
                              <div className="mb-1.5 text-caption text-fg-subtle">{t('detail.rawLog')}</div>
                              <pre className="overflow-x-auto whitespace-pre-wrap wrap-anywhere rounded-control bg-well p-3 font-mono text-caption text-fg">
                                {log.raw_log}
                              </pre>
                            </div>
                          ) : (
                            <p className="text-caption text-fg-muted">{t('detail.noRawLog')}</p>
                          )}
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                ))}
              </tbody>
            </DataTable>
          )}
        </Section>
      </ModalBody>
    </ModalShell>
  );
}
