import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { fetchErrorPages, resetErrorPage, saveErrorPage } from '../../../api/errorPages';
import { getMaintenancePage, resetMaintenancePage, saveMaintenancePage } from '../../../api/maintenance';
import { usePermissions } from '../../../hooks/usePermissions';
import { ErrorBanner, List, Notice, PageHeader, Skeleton } from '../../ui';
import { useActionResult } from '../useActionResult';
import { errorPageTemplate } from './errorPageTemplate';
import type { HtmlPageEntry } from './htmlPageEntry';
import { HtmlPageDialog } from './HtmlPageDialog';
import { HtmlPageRow } from './HtmlPageRow';

/**
 * Custom HTML for NPG's own error pages (#335): the block page and the backend
 * error pages, on every proxy host and the default server, then the shared
 * maintenance page (#419). One list; Edit opens one editor dialog. nginx
 * serves these pages with scripts blocked, so the preview runs sandboxed the
 * same way.
 */
export default function ErrorPageSettings() {
  const { t, i18n } = useTranslation(['settings', 'navigation']);
  const queryClient = useQueryClient();
  const { can } = usePermissions();
  const canWrite = can('settings:write');
  const pages = useQuery({ queryKey: ['error-pages'], queryFn: fetchErrorPages });
  const maintenance = useQuery({ queryKey: ['maintenance-page'], queryFn: getMaintenancePage });
  const [editingId, setEditingId] = useState<string | null>(null);
  // The last save or reset, shown under the row it belongs to.
  const [result, setResult, clearResult] = useActionResult();
  const [resultFor, setResultFor] = useState<string | null>(null);

  const entries: HtmlPageEntry[] = [];
  if (pages.data) {
    const byStatus = new Map(pages.data.pages.map((p) => [p.status_code, p]));
    for (const status of pages.data.statuses) {
      const page = byStatus.get(status);
      entries.push({
        id: `error-page-${status}`,
        title: `${status} · ${t(`errorPages.status.${status}`)}`,
        stored: page ? { html: page.html, updated_at: page.updated_at } : null,
        ariaLabel: t('errorPages.htmlLabel', { status }),
        placeholder: t('errorPages.placeholder'),
        previewTitle: t('errorPages.previewTitle', { status }),
        startLabel: t('errorPages.useTemplate'),
        startHtml: errorPageTemplate(status, t(`errorPages.template.${status}`), i18n.language),
        queryKey: 'error-pages',
        save: (html) => saveErrorPage(status, html),
        reset: () => resetErrorPage(status),
      });
    }
  }
  if (pages.data && maintenance.data) {
    entries.push({
      id: 'maintenance-page',
      title: `503 · ${t('errorPages.maintenance.title')}`,
      description: t('errorPages.maintenance.description'),
      stored: maintenance.data.page,
      ariaLabel: t('errorPages.maintenance.htmlLabel'),
      placeholder: t('errorPages.maintenance.placeholder'),
      previewTitle: t('errorPages.maintenance.previewTitle'),
      startLabel: t('errorPages.maintenance.startFromBuiltin'),
      startHtml: maintenance.data.builtin,
      // An empty field previews the page the hosts show now.
      emptyPreview: maintenance.data.builtin ?? '',
      queryKey: 'maintenance-page',
      save: (html) => saveMaintenancePage(html),
      reset: () => resetMaintenancePage(),
    });
  }
  const editing = entries.find((entry) => entry.id === editingId) ?? null;

  const showResult = (id: string, type: 'success' | 'error', text: string) => {
    setResultFor(id);
    setResult({ type, text });
  };
  const reset = useMutation({
    mutationFn: (entry: HtmlPageEntry) => entry.reset(),
    onMutate: clearResult,
    onSuccess: (_data, entry) => {
      showResult(entry.id, 'success', t('errorPages.resetDone'));
      queryClient.invalidateQueries({ queryKey: [entry.queryKey] });
    },
    onError: (err, entry) => showResult(entry.id, 'error', err instanceof Error ? err.message : t('errorPages.saveError')),
  });
  const handleSaved = (entry: HtmlPageEntry) => {
    setEditingId(null);
    showResult(entry.id, 'success', t('errorPages.saved'));
    queryClient.invalidateQueries({ queryKey: [entry.queryKey] });
  };

  let body: React.ReactNode;
  if (pages.isLoading) {
    body = (
      <List aria-hidden="true">
        {Array.from({ length: 5 }, (_, i) => (
          <Skeleton key={i} className="m-1.5 h-12" />
        ))}
      </List>
    );
  } else if (pages.error || !pages.data) {
    body = (
      <ErrorBanner
        title={t('errorPages.loadFailed')}
        detail={pages.error instanceof Error ? pages.error.message : undefined}
        onRetry={() => pages.refetch()}
      />
    );
  } else {
    body = (
      <List as="ul" aria-label={t('navigation:subTabs.settings.errorPages')}>
        {entries.map((entry) => (
          <HtmlPageRow
            key={entry.id}
            entry={entry}
            canWrite={canWrite}
            onEdit={() => setEditingId(entry.id)}
            onReset={() => reset.mutate(entry)}
            resetting={reset.isPending && reset.variables?.id === entry.id}
            result={resultFor === entry.id ? result : null}
            onDismissResult={clearResult}
          />
        ))}
        {maintenance.isError && (
          <li data-testid="maintenance-page" className="p-1.5">
            <ErrorBanner
              title={t('errorPages.maintenance.loadError')}
              detail={maintenance.error instanceof Error ? maintenance.error.message : undefined}
              onRetry={() => maintenance.refetch()}
            />
          </li>
        )}
      </List>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      <PageHeader title={t('navigation:subTabs.settings.errorPages')} description={t('errorPages.description')} />
      <Notice tone="warning">{t('errorPages.noScripts')}</Notice>
      {body}
      {editing && (
        <HtmlPageDialog
          key={editing.id}
          entry={editing}
          canWrite={canWrite}
          onClose={() => setEditingId(null)}
          onSaved={() => handleSaved(editing)}
        />
      )}
    </div>
  );
}
