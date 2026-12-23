import { useId, useState } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { HelpTip } from './common/HelpTip';
import { getSystemSettings, updateSystemSettings } from '../api/settings';
import type { UpdateSystemSettingsRequest } from '../types/settings';
import { usePermissions } from '../hooks/usePermissions';
import { Badge, Button, Card, ErrorBanner, IconChevronDown, Notice, PageHeader, Skeleton, Textarea, cx } from './ui';
import { UnsavedGuard } from './shell/UnsavedGuard';
import { withEdit } from '../utils/withEdit';

type ListId = 'bad' | 'ai' | 'search' | 'suspicious';
type ListKey = 'bot_list_bad_bots' | 'bot_list_ai_bots' | 'bot_list_search_engines' | 'bot_list_suspicious_clients';

/** One bot list: a row that opens its pattern box. */
function BotListRow({
  label,
  help,
  description,
  hint,
  count,
  open,
  onToggle,
  value,
  onChange,
  placeholder,
  readOnly,
}: {
  label: string;
  help: string;
  description: string;
  hint: string;
  count: string;
  open: boolean;
  onToggle: () => void;
  value: string;
  onChange: (v: string) => void;
  placeholder: string;
  /** A role that may not change settings opens the list to read it. */
  readOnly: boolean;
}) {
  const panelId = useId();
  return (
    <div className="flex flex-col">
      <div className="flex items-center gap-3 px-2 py-1">
        <button
          type="button"
          onClick={onToggle}
          aria-expanded={open}
          aria-controls={panelId}
          className="flex min-w-0 flex-1 items-center gap-3 rounded-control px-2 py-2.5 text-start hover:bg-hover"
        >
          <span className="min-w-0 flex-1">
            <span className="block text-sm font-semibold text-fg">{label}</span>
            <span className="mt-0.5 block text-caption text-fg-subtle">{description}</span>
          </span>
          <Badge className="shrink-0 tabular-nums">{count}</Badge>
          <IconChevronDown
            size={18}
            className={cx('shrink-0 text-fg-subtle transition-[rotate] duration-150 motion-reduce:transition-none', open && 'rotate-180')}
          />
        </button>
        <HelpTip content={help} />
      </div>
      {open && (
        <div id={panelId} className="flex flex-col gap-2 px-4 pt-1 pb-4">
          <p className="text-caption text-fg-subtle">{hint}</p>
          <Textarea
            aria-label={label}
            value={value}
            onChange={(e) => onChange(e.target.value)}
            readOnly={readOnly}
            className="font-mono"
            rows={10}
            placeholder={placeholder}
          />
        </div>
      )}
    </div>
  );
}

export default function BotFilterSettings() {
  const { t } = useTranslation('settings');
  const queryClient = useQueryClient();
  // A role without settings:write reads the lists; nothing it could save is offered. (#222)
  const canWrite = usePermissions().can('settings:write');
  const [editedSettings, setEditedSettings] = useState<UpdateSystemSettingsRequest>({});
  const [expandedList, setExpandedList] = useState<ListId | null>(null);
  const [saveMessage, setSaveMessage] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const { data: settings, isLoading, error: loadError, refetch } = useQuery({
    queryKey: ['systemSettings'],
    queryFn: getSystemSettings,
  });

  const updateMutation = useMutation({
    mutationFn: updateSystemSettings,
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['systemSettings'] });
      setEditedSettings({});
      setSaveMessage({ type: 'success', text: t('messages.saveSuccess') });
      setTimeout(() => setSaveMessage(null), 3000);
    },
    onError: (error: Error) => {
      setSaveMessage({ type: 'error', text: `${t('messages.saveFailed')}: ${error.message}` });
      setTimeout(() => setSaveMessage(null), 5000);
    },
  });

  const handleChange = (key: keyof UpdateSystemSettingsRequest, value: string) => {
    setEditedSettings((prev) => withEdit(prev, settings, key, value));
  };

  const handleSave = () => {
    if (Object.keys(editedSettings).length > 0) {
      updateMutation.mutate(editedSettings);
    }
  };

  const hasChanges = Object.keys(editedSettings).length > 0;

  const toggleList = (list: ListId) => {
    setExpandedList(expandedList === list ? null : list);
  };

  const getListCount = (list: string | undefined) => {
    if (!list) return 0;
    return list.split('\n').filter(l => l.trim()).length;
  };

  const getListValue = (key: ListKey) => {
    return (editedSettings as Record<string, string>)[key] ?? settings?.[key] ?? '';
  };

  const title = t('navigation:sidebar.items.botLists');

  if (isLoading) {
    return (
      <div className="flex flex-col gap-4" aria-busy="true">
        <PageHeader title={title} description={t('system.botfilter.lists.description')} />
        <Skeleton className="h-72 rounded-card" />
      </div>
    );
  }

  if (loadError) {
    return (
      <div className="flex flex-col gap-4">
        <PageHeader title={title} description={t('system.botfilter.lists.description')} />
        <ErrorBanner title={t('common:messages.loadingError')} detail={(loadError as Error).message} onRetry={() => refetch()} />
      </div>
    );
  }

  const lists: { id: ListId; key: ListKey; label: string; help: string; description: string; hint: string; placeholder: string }[] = [
    {
      id: 'bad',
      key: 'bot_list_bad_bots',
      label: t('system.botfilter.lists.badBots.label'),
      help: t('help.botfilter.badBots'),
      description: t('system.botfilter.lists.badBots.description'),
      hint: t('system.botfilter.customAgents.description'),
      placeholder: t('system.botfilter.lists.badBots.placeholder'),
    },
    {
      id: 'ai',
      key: 'bot_list_ai_bots',
      label: t('system.botfilter.lists.aiBots.label'),
      help: t('help.botfilter.aiBots'),
      description: t('system.botfilter.lists.aiBots.description'),
      hint: t('system.botfilter.customAgents.description'),
      placeholder: t('system.botfilter.lists.aiBots.placeholder'),
    },
    {
      id: 'search',
      key: 'bot_list_search_engines',
      label: t('system.botfilter.lists.searchEngines.label'),
      help: t('help.botfilter.searchEngines'),
      description: t('system.botfilter.lists.searchEngines.description'),
      hint: t('system.botfilter.options.allowSearchEngines.description'),
      placeholder: t('system.botfilter.lists.searchEngines.placeholder'),
    },
    {
      // Its description is the warning it used to repeat in a box when open.
      id: 'suspicious',
      key: 'bot_list_suspicious_clients',
      label: t('system.botfilter.options.challengeSuspicious.label'),
      help: t('help.botfilter.suspicious'),
      description: t('system.botfilter.options.challengeSuspicious.description'),
      hint: t('system.botfilter.customAgents.description'),
      placeholder: t('system.botfilter.lists.suspicious.placeholder'),
    },
  ];

  return (
    <div className="flex flex-col gap-4">
      <PageHeader title={title} description={t('system.botfilter.lists.description')} />

      <Notice tone="info">
        <p className="flex items-center font-semibold">
          {t('system.botfilter.defaults.title')}
          <HelpTip contentKey="help.botfilter.defaults" ns="settings" />
        </p>
        <p className="mt-0.5">{t('system.botfilter.defaults.description')}</p>
      </Notice>

      <Card padding="none" className="flex flex-col divide-y divide-subtle py-1">
        {lists.map((list) => (
          <BotListRow
            key={list.id}
            label={list.label}
            help={list.help}
            description={list.description}
            hint={list.hint}
            count={t('system.botfilter.lists.patternCount', { count: getListCount(getListValue(list.key)) })}
            open={expandedList === list.id}
            onToggle={() => toggleList(list.id)}
            value={getListValue(list.key)}
            onChange={(v) => handleChange(list.key, v)}
            placeholder={list.placeholder}
            readOnly={!canWrite}
          />
        ))}
      </Card>

      {saveMessage && (
        <Notice tone={saveMessage.type === 'success' ? 'success' : 'danger'} role={saveMessage.type === 'success' ? 'status' : 'alert'}>
          {saveMessage.text}
        </Notice>
      )}

      {/* One save, enabled once a list differs from what is stored. */}
      <div className="flex items-center justify-end gap-3">
        {!canWrite && <p className="me-auto text-caption text-fg-subtle">{t('common:noPermission')}</p>}
        <UnsavedGuard when={hasChanges && canWrite} />
        <Button
          variant="primary"
          onClick={handleSave}
          disabled={!hasChanges || !canWrite}
          title={canWrite ? undefined : t('common:noPermission')}
          loading={updateMutation.isPending}
        >
          {t('system.buttons.save')}
        </Button>
      </div>
    </div>
  );
}
