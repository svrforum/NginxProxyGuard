import { useTranslation } from 'react-i18next';
import { auditName } from '../../utils/auditText';
import { DATE_TIME, formatDateTime } from '../../utils/dateTime';
import { MatchTypeBadge } from './RuleRow';
import { Badge, Card, DataTable, EmptyState, ErrorBanner, IconLogs, Pagination, Skeleton, type BadgeTone } from '../ui';

/** Columns shown only on a wide card; a narrow one puts their values in the details cell. */
const WIDE = 'hidden @3xl:table-cell';

export interface URIBlockHistoryEntry {
  id: string
  action: string
  resource_type: string
  resource_id: string
  /** What the audit log API returns for the actor. */
  username?: string
  user_email?: string
  ip_address: string
  details: {
    host?: string
    name?: string
    enabled?: boolean
    action?: string
    pattern?: string
    match_type?: string
    rule_id?: string
  }
  created_at: string
}

interface HistoryTabProps {
  historyLoading: boolean;
  historyData: URIBlockHistoryEntry[] | undefined;
  historyError?: Error | null;
  onRetry?: () => void;
  page: number;
  perPage: number;
  total: number;
  onPageChange: (page: number) => void;
}

export function HistoryTab({ historyLoading, historyData, historyError, onRetry, page, perPage, total, onPageChange }: HistoryTabProps) {
  const { t, i18n } = useTranslation(['waf', 'common']);
  const { t: tAudit } = useTranslation('logs');
  const totalPages = Math.max(1, Math.ceil(total / perPage));

  const actionOf = (entry: URIBlockHistoryEntry): { label: string; tone: BadgeTone } => {
    if (entry.details?.action === 'add_rule') return { label: t('uriBlock.history.actions.addRule'), tone: 'success' };
    if (entry.details?.action === 'remove_rule') return { label: t('uriBlock.history.actions.removeRule'), tone: 'danger' };
    return {
      label: entry.details?.enabled ? t('uriBlock.history.actions.enabled') : t('uriBlock.history.actions.disabled'),
      tone: 'neutral',
    };
  };

  let body;
  if (historyLoading) {
    body = (
      <div aria-hidden="true" className="flex flex-col gap-3 px-3 py-2">
        {Array.from({ length: 4 }, (_, i) => (
          <Skeleton key={i} className="h-5 w-full" />
        ))}
      </div>
    );
  } else if (historyError) {
    body = (
      <div className="px-3 pb-3">
        <ErrorBanner title={t('common:messages.loadingError')} detail={historyError.message} onRetry={onRetry} />
      </div>
    );
  } else if (!historyData || historyData.length === 0) {
    body = <EmptyState icon={<IconLogs />} title={t('uriBlock.history.empty')} />;
  } else {
    body = (
      // @container: a narrow card shows one cell per entry with every value in it.
      <DataTable wrapperClassName="@container">
        <thead className="hidden @3xl:table-header-group">
          <tr className="whitespace-nowrap">
            <th>{t('uriBlock.history.time')}</th>
            <th>{t('uriBlock.history.action')}</th>
            <th>{t('uriBlock.history.host')}</th>
            <th className="w-full">{t('uriBlock.history.details')}</th>
            <th>{t('uriBlock.history.user')}</th>
          </tr>
        </thead>
        <tbody>
          {historyData.map((entry) => {
            const action = actionOf(entry);
            const host = entry.details?.host || auditName({ ...entry, action_label: '', resource_name: entry.details?.name }, tAudit);
            const time = formatDateTime(entry.created_at, DATE_TIME, i18n.language);
            const user = entry.username || entry.user_email || '-';
            const pattern = (entry.details?.pattern || entry.details?.match_type) && (
              <div className="flex min-w-0 items-center gap-2">
                {entry.details?.pattern && (
                  <code className="min-w-0 truncate font-mono text-[0.8125rem]" title={entry.details.pattern}>
                    {entry.details.pattern}
                  </code>
                )}
                {entry.details?.match_type && <MatchTypeBadge matchType={entry.details.match_type} />}
              </div>
            );
            return (
              <tr key={entry.id}>
                <td className={`whitespace-nowrap text-fg-muted tabular-nums ${WIDE}`}>{time}</td>
                <td className={WIDE}>
                  <Badge tone={action.tone}>{action.label}</Badge>
                </td>
                <td className={WIDE}>
                  <span className="block max-w-[14rem] truncate font-semibold" title={host}>
                    {host || '-'}
                  </span>
                </td>
                <td className="max-w-0">
                  <div className="flex flex-col gap-1 @3xl:hidden">
                    <div className="flex min-w-0 items-center gap-2">
                      <Badge tone={action.tone}>{action.label}</Badge>
                      <span className="min-w-0 truncate font-semibold" title={host}>
                        {host || '-'}
                      </span>
                    </div>
                    {pattern}
                    <span className="truncate text-caption text-fg-muted tabular-nums">
                      {time} · {user}
                    </span>
                  </div>
                  <div className="hidden @3xl:block">{pattern}</div>
                </td>
                <td className={`whitespace-nowrap text-fg-muted ${WIDE}`}>{user}</td>
              </tr>
            );
          })}
        </tbody>
      </DataTable>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      <Card padding="none" className="px-1 pt-4 pb-2">
        {body}
      </Card>
      {!historyLoading && !historyError && total > 0 && (
        <Pagination
          page={page}
          totalPages={totalPages}
          onPageChange={onPageChange}
          labels={{
            nav: t('common:pagination.page'),
            previous: t('common:buttons.previous'),
            next: t('common:buttons.next'),
          }}
          summary={t('common:pagination.showing', {
            from: (page - 1) * perPage + 1,
            to: Math.min(page * perPage, total),
            total,
          })}
        />
      )}
    </div>
  );
}
