import { useEffect, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { confirmAccessListDNS } from '../../api/access';
import type { ApiError } from '../../api/client';
import { getDNSEntries } from '../../api/dnsEntries';
import { getSystemSettings } from '../../api/settings';
import { usePageVisibility } from '../../hooks/usePageVisibility';
import { usePermissions } from '../../hooks/usePermissions';
import { DnsConfirmDialog } from '../common/dns/DnsConfirmDialog';
import DnsEntryApplyBar from './DnsEntryApplyBar';
import DnsEntryOverviewTable from './DnsEntryOverviewTable';
import DnsEntryTunablesCard, { DNS_TUNABLES_FORM_ID } from './DnsEntryTunablesCard';
import { useDnsEntryTunables } from './useDnsEntryTunables';
import { ErrorBanner } from '../proxy-host-list/ErrorBanner';
import {
  Badge,
  Button,
  Card,
  EmptyState,
  IconButton,
  IconX,
  Notice,
  PageHeader,
  Section,
  Skeleton,
  type NoticeTone,
} from '../ui';
import { dnsOverviewNeedsPolling, type DnsNotice, type DnsNoticeTone } from './dnsEntryOverview';

const NOTICE_TONES: Record<DnsNoticeTone, NoticeTone> = {
  success: 'success',
  info: 'info',
  warning: 'warning',
  error: 'danger',
};

function errorText(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/**
 * Settings › Security › Domain entries (DDNS) (#320): the tunables,
 * every domain in use with its state, the apply state and "Apply now".
 */
export default function DnsEntrySettings() {
  const { t } = useTranslation(['dnsEntries', 'navigation', 'common']);
  const queryClient = useQueryClient();
  const { can, isLoading: permissionsLoading } = usePermissions();
  // Both GETs need settings:read. Ask only once the role is known: the
  // permission hook allows everything while /auth/me loads, and a role
  // without settings that opens this URL directly must fire no request.
  const canRead = !permissionsLoading && can('settings:read');
  const canWrite = can('settings:write');
  // "Allow again" goes through an access list's confirm route.
  const canConfirm = can('access:write');
  const isVisible = usePageVisibility();
  const [notice, setNotice] = useState<DnsNotice | null>(null);
  const [confirming, setConfirming] = useState<{ hostname: string; listId: string } | null>(null);

  const settingsQuery = useQuery({
    queryKey: ['systemSettings'],
    queryFn: getSystemSettings,
    enabled: canRead,
  });
  const overviewQuery = useQuery({
    queryKey: ['dns-entries'],
    queryFn: getDNSEntries,
    enabled: canRead,
    // Poll only on a visible tab while something waits (BackupManager pattern).
    refetchInterval: (query) => (isVisible && dnsOverviewNeedsPolling(query.state.data) ? 10_000 : false),
  });

  // A success fades out; a problem stays until the next message or Close.
  useEffect(() => {
    if (notice?.tone !== 'success') return undefined;
    const timer = setTimeout(() => setNotice(null), 5000);
    return () => clearTimeout(timer);
  }, [notice]);

  const stored = settingsQuery.data?.dns_entry_settings;
  const tunables = useDnsEntryTunables(stored, canWrite, setNotice);
  const overview = overviewQuery.data;
  const entries = overview?.entries ?? [];
  const reviewCount = entries.filter((entry) => entry.status === 'needs_review').length;
  const overviewCounts = overview && (
    <>
      {reviewCount > 0 && <Badge tone="warning">{t('overview.needsReview', { count: reviewCount })}</Badge>}
      <span className="text-fg-muted">
        {t('overview.total', { count: overview.total_names, max: overview.settings.max_total })}
      </span>
    </>
  );
  const confirmEntry = confirming ? entries.find((entry) => entry.hostname === confirming.hostname) : undefined;

  const finishConfirm = (hostname: string, refusal?: ApiError) => {
    setConfirming(null);
    queryClient.invalidateQueries({ queryKey: ['dns-entries'] });
    queryClient.invalidateQueries({ queryKey: ['access-lists'] });
    queryClient.invalidateQueries({ queryKey: ['accessLists'] });
    setNotice(
      refusal
        ? { tone: 'warning', text: t('overview.confirmReloadRejected', { name: hostname }), details: refusal.details }
        : { tone: 'success', text: t('overview.confirmed', { name: hostname }) },
    );
  };

  if (!permissionsLoading && !can('settings:read')) {
    return (
      <Card padding="none">
        <EmptyState title={t('navigation:noPermission.title')} description={t('navigation:noPermission.hint')} />
      </Card>
    );
  }

  return (
    <div className="flex flex-col gap-4" data-testid="dns-entry-settings">
      <PageHeader
        title={t('navigation:subTabs.settings.dnsEntries')}
        description={t('settings.summary')}
        actions={
          <>
            {tunables.modified && (
              <Button onClick={() => tunables.setDraft({})} disabled={tunables.isSaving}>
                {t('common:buttons.reset')}
              </Button>
            )}
            <Button
              type="submit"
              form={DNS_TUNABLES_FORM_ID}
              variant="primary"
              data-testid="dns-entry-settings-save"
              disabled={!tunables.canSave}
              title={canWrite ? undefined : t('common:noPermission')}
              loading={tunables.isSaving}
            >
              {tunables.isSaving ? t('common:status.saving') : t('common:buttons.save')}
            </Button>
          </>
        }
      />

      {notice && (
        <Notice
          role={notice.tone === 'error' ? 'alert' : 'status'}
          data-testid="dns-entry-notice"
          tone={NOTICE_TONES[notice.tone]}
          action={
            <IconButton
              variant="ghost"
              size="sm"
              icon={<IconX />}
              aria-label={t('common:buttons.close')}
              title={t('common:buttons.close')}
              onClick={() => setNotice(null)}
            />
          }
        >
          <p>{notice.text}</p>
          {notice.details && <p className="mt-1 font-mono text-caption whitespace-pre-wrap [overflow-wrap:anywhere]">{notice.details}</p>}
        </Notice>
      )}

      {overview && !overview.settings.enabled && (
        <Notice role="alert" tone="warning">
          {overview.env_disabled ? t('settings.envDisabledBanner') : t('settings.disabledBanner')}
        </Notice>
      )}

      <Notice>
        <p>{t('settings.description')}</p>
        <p className="mt-1.5 text-caption">{t('guide.common')}</p>
        <p className="mt-1 text-caption">{t('guide.ipv6')}</p>
      </Notice>

      {stored && tunables.values ? (
        <DnsEntryTunablesCard
          tunables={{ ...tunables, values: tunables.values }}
          envDisabled={overview?.env_disabled}
          envIntervalSeconds={overview?.env_interval_seconds}
          totalNames={overview?.total_names}
          canWrite={canWrite}
        />
      ) : settingsQuery.error ? (
        <ErrorBanner
          title={t('settings.loadError', { error: errorText(settingsQuery.error) })}
          onRetry={() => settingsQuery.refetch()}
        />
      ) : (
        <Card className="flex flex-col gap-3">
          <Skeleton className="h-10" />
          <Skeleton className="h-24" />
        </Card>
      )}

      <Section
        title={t('overview.title')}
        description={t('overview.description')}
        action={overview && <div className="hidden flex-wrap items-center gap-2 text-sm sm:flex">{overviewCounts}</div>}
      >
        {/* Below 640 the counts sit under the description at full width; beside it
            they squeezed the description into a narrow column. */}
        {overview && <div className="-mt-2 flex flex-wrap items-center gap-2 text-sm sm:hidden">{overviewCounts}</div>}
        {!overview ? (
          overviewQuery.error ? (
            <ErrorBanner
              title={t('overview.loadError', { error: errorText(overviewQuery.error) })}
              onRetry={() => overviewQuery.refetch()}
            />
          ) : (
            <Skeleton className="h-24" />
          )
        ) : (
          <>
            {overviewQuery.error && (
              <ErrorBanner
                title={t('overview.loadError', { error: errorText(overviewQuery.error) })}
                onRetry={() => overviewQuery.refetch()}
              />
            )}
            <DnsEntryApplyBar apply={overview.apply} canWrite={canWrite} onMessage={setNotice} />
            {entries.length === 0 ? (
              <p className="text-body text-fg-muted">{t('overview.empty')}</p>
            ) : (
              <DnsEntryOverviewTable
                entries={entries}
                canConfirm={canConfirm}
                onConfirm={(hostname, listId) => setConfirming({ hostname, listId })}
              />
            )}
          </>
        )}
      </Section>

      {confirming && confirmEntry && (
        <DnsConfirmDialog
          key={confirming.hostname}
          status={confirmEntry}
          onSubmit={(req) => confirmAccessListDNS(confirming.listId, req)}
          onRefetch={() => {
            void overviewQuery.refetch();
          }}
          onFinished={(refusal) => finishConfirm(confirming.hostname, refusal)}
          onClose={() => setConfirming(null)}
        />
      )}
    </div>
  );
}
