import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { getMaintenancePage, resetMaintenancePage, saveMaintenancePage } from '../../../api/maintenance';
import { usePermissions } from '../../../hooks/usePermissions';

/**
 * The page shown by every host in maintenance mode that has none of its own
 * (#419). Served like the custom error pages, with scripts blocked.
 */
export function MaintenancePageCard() {
  const { t } = useTranslation('settings');
  const queryClient = useQueryClient();
  const { can } = usePermissions();
  const canWrite = can('settings:write');
  const { data, isError, refetch } = useQuery({ queryKey: ['maintenance-page'], queryFn: getMaintenancePage });
  const [html, setHtml] = useState('');
  const [preview, setPreview] = useState(false);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);

  useEffect(() => {
    if (data) setHtml(data.page?.html ?? '');
  }, [data]);

  const done = (text: string) => {
    setMessage({ ok: true, text });
    queryClient.invalidateQueries({ queryKey: ['maintenance-page'] });
  };
  const fail = (err: unknown) => setMessage({ ok: false, text: err instanceof Error ? err.message : t('errorPages.saveError') });
  const save = useMutation({ mutationFn: () => saveMaintenancePage(html), onSuccess: () => done(t('errorPages.saved')), onError: fail });
  const reset = useMutation({ mutationFn: () => resetMaintenancePage(), onSuccess: () => done(t('errorPages.resetDone')), onError: fail });
  const busy = save.isPending || reset.isPending;
  const page = data?.page ?? null;
  // An empty field previews the page the hosts show now.
  const shown = html.trim() ? html : data?.builtin ?? '';

  if (isError) {
    return (
      <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-700 dark:bg-slate-800" data-testid="maintenance-page">
        <p className="text-sm text-red-600 dark:text-red-400">{t('errorPages.maintenance.loadError')}</p>
        <button
          type="button"
          onClick={() => refetch()}
          className="mt-2 rounded-lg bg-slate-100 px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-200 dark:bg-slate-700 dark:text-slate-200 dark:hover:bg-slate-600"
        >
          {t('errorPages.maintenance.retry')}
        </button>
      </div>
    );
  }
  if (!data) return null;
  return (
    <div className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-700 dark:bg-slate-800" data-testid="maintenance-page">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-white">503 · {t('errorPages.maintenance.title')}</h3>
        <span
          className={`rounded-md px-2 py-0.5 text-xs font-medium ${page ? 'bg-indigo-50 text-indigo-700 dark:bg-indigo-900/30 dark:text-indigo-300' : 'bg-slate-100 text-slate-600 dark:bg-slate-700 dark:text-slate-300'}`}
        >
          {page ? t('errorPages.custom') : t('errorPages.builtIn')}
        </span>
      </div>
      <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{t('errorPages.maintenance.description')}</p>

      <textarea
        value={html}
        onChange={(e) => setHtml(e.target.value)}
        readOnly={!canWrite}
        rows={10}
        spellCheck={false}
        aria-label={t('errorPages.maintenance.htmlLabel')}
        placeholder={t('errorPages.maintenance.placeholder')}
        className="mt-3 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-800 focus:outline-none focus:ring-2 focus:ring-primary-500 dark:border-slate-600 dark:bg-slate-900 dark:text-slate-200"
      />

      {preview && (
        <iframe
          title={t('errorPages.maintenance.previewTitle')}
          sandbox=""
          srcDoc={shown}
          className="mt-3 h-72 w-full rounded-lg border border-slate-200 bg-white dark:border-slate-700"
        />
      )}

      {message && (
        <p role="status" className={`mt-2 text-sm ${message.ok ? 'text-green-700 dark:text-green-400' : 'text-red-600 dark:text-red-400'}`}>{message.text}</p>
      )}

      <div className="mt-3 flex flex-wrap gap-2">
        {canWrite && !html.trim() && (
          <button
            type="button"
            onClick={() => setHtml(data.builtin)}
            className="rounded-lg bg-slate-100 px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-200 dark:bg-slate-700 dark:text-slate-200 dark:hover:bg-slate-600"
          >
            {t('errorPages.maintenance.startFromBuiltin')}
          </button>
        )}
        <button
          type="button"
          onClick={() => setPreview((v) => !v)}
          className="rounded-lg bg-slate-100 px-3 py-2 text-sm font-medium text-slate-700 hover:bg-slate-200 dark:bg-slate-700 dark:text-slate-200 dark:hover:bg-slate-600"
        >
          {preview ? t('errorPages.hidePreview') : t('errorPages.preview')}
        </button>
        {canWrite && (
          <button
            type="button"
            onClick={() => {
              setMessage(null);
              save.mutate();
            }}
            disabled={busy || !html.trim() || html === page?.html}
            className="rounded-lg bg-indigo-600 px-3 py-2 text-sm font-medium text-white hover:bg-indigo-700 disabled:opacity-50"
          >
            {t('errorPages.save')}
          </button>
        )}
        {canWrite && page && (
          <button
            type="button"
            onClick={() => {
              setMessage(null);
              reset.mutate();
            }}
            disabled={busy}
            className="rounded-lg px-3 py-2 text-sm font-medium text-red-600 hover:bg-red-50 disabled:opacity-50 dark:text-red-400 dark:hover:bg-red-900/20"
          >
            {t('errorPages.reset')}
          </button>
        )}
      </div>
    </div>
  );
}
