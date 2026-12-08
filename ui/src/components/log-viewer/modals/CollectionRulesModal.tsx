import { useId, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { fetchLogRules, updateLogRules } from '../../../api/logs';
import type { HostLogRules } from '../../../types/log';
import { usePermissions } from '../../../hooks/usePermissions';
import { ModalShell } from '../../common/ModalShell';
import { Badge, Button, EmptyState, IconSearch, ModalBody, ModalHeader, Notice, SearchInput, Section, Spinner } from '../../ui';
import { HostLogRulesEditor } from './HostLogRulesEditor';

const SUMMARY_LIMIT = 6;

const skipsNothing = (r: HostLogRules) =>
  !r.skip_all && r.skip_statuses.length === 0 && r.skip_methods.length === 0 && r.skip_paths.length === 0;

/** What a host's rules leave out, in one line. */
function RulesSummary({ rules }: { rules: HostLogRules }) {
  const { t } = useTranslation('logs');
  if (rules.skip_all) {
    return <Badge tone="warning">{t('collectionRules.skipAll')}</Badge>;
  }
  const entries = [...rules.skip_statuses, ...rules.skip_methods, ...rules.skip_paths];
  if (entries.length === 0) {
    return <span className="text-caption text-fg-subtle">{t('collectionRules.storeAll')}</span>;
  }
  // A list takes up to 50 entries of each kind; the editor shows them all.
  const shown = entries.slice(0, SUMMARY_LIMIT);
  return (
    <span className="flex min-w-0 flex-wrap gap-1" title={entries.join(', ')}>
      {shown.map((e) => (
        <code key={e} className="max-w-full truncate rounded-badge bg-chip px-1.5 py-0.5 font-mono text-micro font-medium text-fg-muted">
          {e}
        </code>
      ))}
      {entries.length > shown.length && (
        <span className="px-1 py-0.5 text-micro text-fg-subtle">+{entries.length - shown.length}</span>
      )}
    </span>
  );
}

/**
 * The hosts' log rules (#347): which access log lines of each proxy host are
 * not stored. Opened from the access log toolbar; editing needs logs:write.
 */
export function CollectionRulesModal({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation('logs');
  const queryClient = useQueryClient();
  const { can } = usePermissions();
  const canWrite = can('logs:write');
  const [search, setSearch] = useState('');
  const [editing, setEditing] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const titleId = useId();

  const rulesQuery = useQuery({ queryKey: ['log-rules'], queryFn: fetchLogRules });
  const save = useMutation({
    mutationFn: ({ id, rules }: { id: string; rules: HostLogRules }) => updateLogRules(id, rules),
    onSuccess: () => {
      setEditing(null);
      setError(null);
      queryClient.invalidateQueries({ queryKey: ['log-rules'] });
    },
    onError: (err) => setError(err instanceof Error ? err.message : String(err)),
  });

  const hosts = useMemo(() => {
    const q = search.trim().toLowerCase();
    const found = (rulesQuery.data ?? []).filter(
      (h) => !q || h.domain_names.some((d) => d.toLowerCase().includes(q)),
    );
    // Hosts with rules first, each group in the server's order (by domain).
    return [...found].sort((a, b) => Number(skipsNothing(a)) - Number(skipsNothing(b)));
  }, [rulesQuery.data, search]);

  const openEditor = (id: string) => {
    setEditing(id);
    setError(null);
  };

  return (
    <ModalShell isOpen onClose={onClose} closeOnBackdrop={false} panelClassName="max-w-3xl" bodyScroll labelledById={titleId}>
      <ModalHeader
        title={t('collectionRules.title')}
        titleId={titleId}
        onClose={onClose}
        closeLabel={t('common:buttons.close')}
      />
      <ModalBody>
        <div className="flex flex-col gap-1.5 px-1">
          <p className="text-sm text-fg-muted">{t('collectionRules.intro')}</p>
          <p className="text-caption text-fg-subtle">{t('collectionRules.caution')}</p>
        </div>
        {!canWrite && <Notice tone="warning">{t('collectionRules.readOnly')}</Notice>}
        <SearchInput
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          onClear={() => setSearch('')}
          clearLabel={t('common:buttons.clear')}
          placeholder={t('collectionRules.search')}
          aria-label={t('collectionRules.search')}
        />
        {rulesQuery.isLoading ? (
          <div className="flex justify-center py-8">
            <Spinner />
          </div>
        ) : rulesQuery.isError ? (
          <Notice tone="danger" role="alert">
            {rulesQuery.error instanceof Error ? rulesQuery.error.message : String(rulesQuery.error)}
          </Notice>
        ) : hosts.length === 0 ? (
          <EmptyState icon={<IconSearch />} title={search.trim() ? t('collectionRules.noMatch') : t('collectionRules.empty')} />
        ) : (
          <Section variant="rows">
            <ul className="flex flex-col">
              {hosts.map((h) => (
                <li key={h.proxy_host_id} className="border-t border-subtle px-3.5 py-3 first:border-t-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="min-w-0 max-w-full truncate text-label text-fg" title={h.domain_names.join(', ')}>
                      {h.domain_names[0]}
                      {h.domain_names.length > 1 && ` +${h.domain_names.length - 1}`}
                    </span>
                    {h.proxy_type === 'stream' && <Badge>{t('collectionRules.streamHost')}</Badge>}
                    {!h.enabled && <Badge>{t('collectionRules.disabledHost')}</Badge>}
                    <RulesSummary rules={h} />
                    {editing !== h.proxy_host_id && (
                      <Button
                        size="sm"
                        variant="ghost"
                        className="ms-auto"
                        onClick={() => openEditor(h.proxy_host_id)}
                        disabled={!canWrite}
                        title={canWrite ? undefined : t('common:noPermission')}
                      >
                        {t('collectionRules.edit')}
                      </Button>
                    )}
                  </div>
                  {editing === h.proxy_host_id && (
                    <HostLogRulesEditor
                      rules={h}
                      saving={save.isPending}
                      error={error}
                      onSave={(rules) => save.mutate({ id: h.proxy_host_id, rules })}
                      onCancel={() => setEditing(null)}
                      stream={h.proxy_type === 'stream'}
                    />
                  )}
                </li>
              ))}
            </ul>
          </Section>
        )}
      </ModalBody>
    </ModalShell>
  );
}
