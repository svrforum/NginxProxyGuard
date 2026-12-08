import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { getMaintenancePage, resetMaintenancePage, saveMaintenancePage } from '../../../api/maintenance';
import { usePermissions } from '../../../hooks/usePermissions';
import { ErrorBanner } from '../../proxy-host-list/ErrorBanner';
import { useActionResult } from '../useActionResult';
import { HtmlPageCard } from './HtmlPageCard';

/**
 * The page shown by every host in maintenance mode that has none of its own
 * (#419). Served like the custom error pages, with scripts blocked.
 */
export function MaintenancePageCard() {
  const { t } = useTranslation('settings');
  const queryClient = useQueryClient();
  const { can } = usePermissions();
  const canWrite = can('settings:write');
  const { data, isError, error, refetch } = useQuery({ queryKey: ['maintenance-page'], queryFn: getMaintenancePage });
  const [html, setHtml] = useState('');
  const [result, setResult, clearResult] = useActionResult();

  useEffect(() => {
    if (data) setHtml(data.page?.html ?? '');
  }, [data]);

  const done = (text: string) => {
    setResult({ type: 'success', text });
    queryClient.invalidateQueries({ queryKey: ['maintenance-page'] });
  };
  const fail = (err: unknown) => setResult({ type: 'error', text: err instanceof Error ? err.message : t('errorPages.saveError') });
  const save = useMutation({ mutationFn: () => saveMaintenancePage(html), onMutate: clearResult, onSuccess: () => done(t('errorPages.saved')), onError: fail });
  const reset = useMutation({ mutationFn: () => resetMaintenancePage(), onMutate: clearResult, onSuccess: () => done(t('errorPages.resetDone')), onError: fail });
  const busy = save.isPending || reset.isPending;
  const page = data?.page ?? null;

  if (isError) {
    return (
      <div data-testid="maintenance-page">
        <ErrorBanner
          title={t('errorPages.maintenance.loadError')}
          detail={error instanceof Error ? error.message : undefined}
          onRetry={() => refetch()}
        />
      </div>
    );
  }
  if (!data) return null;
  return (
    <HtmlPageCard
      testId="maintenance-page"
      title={`503 · ${t('errorPages.maintenance.title')}`}
      description={t('errorPages.maintenance.description')}
      isCustom={!!page}
      html={html}
      onHtml={setHtml}
      ariaLabel={t('errorPages.maintenance.htmlLabel')}
      placeholder={t('errorPages.maintenance.placeholder')}
      previewTitle={t('errorPages.maintenance.previewTitle')}
      // An empty field previews the page the hosts show now.
      previewHtml={html.trim() ? html : (data.builtin ?? '')}
      startLabel={t('errorPages.maintenance.startFromBuiltin')}
      onStart={() => setHtml(data.builtin)}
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
