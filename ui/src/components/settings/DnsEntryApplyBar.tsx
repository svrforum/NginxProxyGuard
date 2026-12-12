import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { isNginxReloadRefusal } from '../../api/client';
import { applyDNSEntriesNow } from '../../api/dnsEntries';
import type { DNSApplyState } from '../../types/dnsEntries';
import { HelpTip } from '../common/HelpTip';
import { Button, Notice } from '../ui';
import { formatDnsTime } from '../common/dns/dnsName';
import { applyOutcomeTone, DNS_APPLY_OUTCOMES, type DnsNotice } from './dnsEntryOverview';

interface DnsEntryApplyBarProps {
  apply: DNSApplyState;
  canWrite: boolean;
  onMessage: (notice: DnsNotice) => void;
}

/**
 * The apply line of the overview: the last DNS apply, what
 * waits for nginx, why the last apply failed, and "Apply now". The blocking
 * file and nginx's message arrive only for callers with proxy:read.
 */
export default function DnsEntryApplyBar({ apply, canWrite, onMessage }: DnsEntryApplyBarProps) {
  const { t, i18n } = useTranslation(['dnsEntries', 'common']);
  const queryClient = useQueryClient();
  const time = (iso: string | null) => formatDnsTime(iso, i18n.language);

  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: ['dns-entries'] });
    // The access list screens show the same per-name state.
    queryClient.invalidateQueries({ queryKey: ['access-lists'] });
    queryClient.invalidateQueries({ queryKey: ['accessLists'] });
  };

  const applyNow = useMutation({
    mutationFn: () => applyDNSEntriesNow(),
    onSuccess: (res) => {
      refresh();
      const details = [res.blocking_file, res.detail].filter((s): s is string => !!s).join('\n');
      onMessage({
        tone: applyOutcomeTone(res.outcome),
        text: DNS_APPLY_OUTCOMES.includes(res.outcome)
          ? t(`overview.applyResult.${res.outcome}`)
          : t('overview.applyResult.other', { outcome: res.outcome }),
        details: details || undefined,
      });
    },
    onError: (err: Error) => {
      refresh();
      if (isNginxReloadRefusal(err)) {
        // The files stay as written; the running nginx keeps its configuration.
        onMessage({ tone: 'error', text: t('overview.applyResult.rejected'), details: err.details });
        return;
      }
      onMessage({ tone: 'error', text: t('overview.applyResult.error', { error: err.message }) });
    },
  });

  const blockedReason = apply.blocked_outcome
    ? t(`blocked.${apply.blocked_outcome}`, { defaultValue: apply.blocked_outcome })
    : '';

  return (
    <div className="flex flex-col gap-3 border-b border-subtle pb-4 sm:flex-row sm:items-start sm:justify-between">
      <div className="flex min-w-0 flex-col gap-1 text-sm">
        <p className="text-fg">
          {apply.last_dns_reload_at
            ? t('overview.apply.lastReload', { time: time(apply.last_dns_reload_at) })
            : t('overview.apply.noReload')}
        </p>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
          <span className={apply.pending_additions > 0 ? 'text-warning' : 'text-fg-muted'}>
            {t('overview.apply.pendingAdditions', { count: apply.pending_additions })}
          </span>
          <span className="inline-flex items-center">
            <span className={apply.revoke_pending > 0 ? 'font-semibold text-danger' : 'text-fg-muted'}>
              {t('overview.apply.revokePending', { count: apply.revoke_pending })}
            </span>
            <HelpTip contentKey="overview.apply.revokePendingHelp" ns="dnsEntries" />
          </span>
        </div>
        {apply.blocked_outcome && (
          <Notice tone="danger" className="mt-2">
            <p className="font-semibold">{t('overview.apply.blockedTitle', { reason: blockedReason })}</p>
            {apply.blocking_file && (
              <p className="mt-1 font-mono text-caption [overflow-wrap:anywhere]">
                {t('overview.apply.blockingFile', { file: apply.blocking_file })}
              </p>
            )}
            {apply.blocked_detail && <p className="mt-1 font-mono text-caption [overflow-wrap:anywhere]">{apply.blocked_detail}</p>}
            {apply.next_retry_at && (
              <p className="mt-1 text-caption">{t('overview.apply.nextRetry', { time: time(apply.next_retry_at) })}</p>
            )}
          </Notice>
        )}
      </div>
      {/* Says what the button does before it is pressed: it reloads nginx. */}
      <div className="flex shrink-0 flex-col gap-1 sm:max-w-72 sm:items-end">
        <Button
          data-testid="dns-entries-apply"
          onClick={() => applyNow.mutate()}
          disabled={!canWrite}
          title={canWrite ? undefined : t('common:noPermission')}
          loading={applyNow.isPending}
        >
          {applyNow.isPending ? t('overview.apply.applying') : t('overview.apply.button')}
        </Button>
        <p className="text-caption text-fg-muted sm:text-end">{t('overview.apply.buttonHelp')}</p>
      </div>
    </div>
  );
}
