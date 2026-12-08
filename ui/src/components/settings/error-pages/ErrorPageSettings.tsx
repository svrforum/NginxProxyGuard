import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { fetchErrorPages, resetErrorPage, saveErrorPage, type CustomErrorPage } from '../../../api/errorPages';
import { usePermissions } from '../../../hooks/usePermissions';
import { ErrorBanner } from '../../proxy-host-list/ErrorBanner';
import { Card, Notice, PageHeader, Skeleton } from '../../ui';
import { useActionResult } from '../useActionResult';
import { errorPageTemplate } from './errorPageTemplate';
import { HtmlPageCard } from './HtmlPageCard';
import { MaintenancePageCard } from './MaintenancePageCard';

/**
 * Custom HTML for NPG's own error pages (#335): the block page and the backend
 * error pages, on every proxy host and the default server. nginx serves them
 * with scripts blocked, so the preview runs sandboxed the same way.
 */
export default function ErrorPageSettings() {
  const { t } = useTranslation(['settings', 'navigation']);
  const { data, isLoading, error, refetch } = useQuery({ queryKey: ['error-pages'], queryFn: fetchErrorPages });

  let body: React.ReactNode;
  if (isLoading) {
    body = (
      <Card className="flex flex-col gap-3">
        <Skeleton className="h-10" />
        <Skeleton className="h-40" />
      </Card>
    );
  } else if (error || !data) {
    body = (
      <ErrorBanner
        title={t('errorPages.loadFailed')}
        detail={error instanceof Error ? error.message : undefined}
        onRetry={() => refetch()}
      />
    );
  } else {
    const byStatus = new Map(data.pages.map((p) => [p.status_code, p]));
    body = (
      <>
        {data.statuses.map((status) => (
          <ErrorPageCard key={status} status={status} page={byStatus.get(status)} />
        ))}
        <MaintenancePageCard />
      </>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      <PageHeader title={t('navigation:subTabs.settings.errorPages')} description={t('errorPages.description')} />
      <Notice tone="warning">{t('errorPages.noScripts')}</Notice>
      {body}
    </div>
  );
}

function ErrorPageCard({ status, page }: { status: number; page?: CustomErrorPage }) {
  const { t } = useTranslation('settings');
  const queryClient = useQueryClient();
  const { can } = usePermissions();
  const canWrite = can('settings:write');
  const [html, setHtml] = useState(page?.html ?? '');
  const [result, setResult, clearResult] = useActionResult();
  // The field follows the stored page when that changes (a save or a reset),
  // without remounting the card: a remount would drop the result just shown.
  const stored = page?.html ?? '';
  const storedAt = page?.updated_at ?? '';
  useEffect(() => {
    setHtml(stored);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- only when the stored copy changes
  }, [storedAt]);

  const done = (text: string) => {
    setResult({ type: 'success', text });
    queryClient.invalidateQueries({ queryKey: ['error-pages'] });
  };
  const fail = (err: unknown) => setResult({ type: 'error', text: err instanceof Error ? err.message : t('errorPages.saveError') });
  const save = useMutation({ mutationFn: () => saveErrorPage(status, html), onMutate: clearResult, onSuccess: () => done(t('errorPages.saved')), onError: fail });
  const reset = useMutation({ mutationFn: () => resetErrorPage(status), onMutate: clearResult, onSuccess: () => done(t('errorPages.resetDone')), onError: fail });
  const busy = save.isPending || reset.isPending;

  return (
    <HtmlPageCard
      testId={`error-page-${status}`}
      title={`${status} · ${t(`errorPages.status.${status}`)}`}
      isCustom={!!page}
      html={html}
      onHtml={setHtml}
      ariaLabel={t('errorPages.htmlLabel', { status })}
      placeholder={t('errorPages.placeholder')}
      previewTitle={t('errorPages.previewTitle', { status })}
      previewHtml={html.trim() ? html : ''}
      startLabel={t('errorPages.useTemplate')}
      onStart={() => setHtml(errorPageTemplate(status))}
      canWrite={canWrite}
      busy={busy}
      saveDisabled={busy || !html.trim() || html === page?.html}
      onSave={() => save.mutate()}
      onReset={() => reset.mutate()}
      result={result}
      onDismissResult={clearResult}
    />
  );
}
