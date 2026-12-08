import { useTranslation } from 'react-i18next';
import type { URIMatchType } from '../../types/security';
import type { GlobalURIBlock } from '../../api/security';
import { DnsHostnamesField, type DnsListDomains } from '../common/dns/DnsHostnamesField';
import { RuleExceptionIPs } from './RuleExceptionIPs';
import { RuleForm, type RuleTemplate } from './RuleForm';
import { RuleRow } from './RuleRow';
import { ExceptionIPList } from './ExceptionIPList';
import { Badge, Button, Checkbox, IconPlus, IconTrash, Notice, Section, Skeleton, Switch, useConfirm } from '../ui';

interface GlobalTabProps {
  globalLoading: boolean;
  globalSaveMessage: { type: 'success' | 'error'; message: string } | null;
  hasGlobalPendingChanges: boolean;
  effectiveGlobalEnabled: boolean;
  effectiveGlobalAllowPrivate: boolean;
  effectiveGlobalExceptionIPs: string[];
  effectiveGlobalRules: GlobalURIBlock['rules'];
  updateGlobalIsPending: boolean;
  showGlobalAddForm: boolean;
  setShowGlobalAddForm: (v: boolean) => void;
  globalPattern: string;
  setGlobalPattern: (v: string) => void;
  globalMatchType: URIMatchType;
  setGlobalMatchType: (v: URIMatchType) => void;
  globalDescription: string;
  setGlobalDescription: (v: string) => void;
  setPendingGlobalEnabled: (v: boolean) => void;
  setPendingGlobalAllowPrivate: (v: boolean) => void;
  setPendingGlobalExceptionIPs: (v: string[]) => void;
  setPendingGlobalRules: (v: GlobalURIBlock['rules']) => void;
  /** The exception domains as edited (#320), and their state, permission and confirm route. */
  globalExceptionHostnames: string[];
  setPendingGlobalExceptionHostnames: (v: string[]) => void;
  globalDomains: DnsListDomains;
  handleSaveGlobalChanges: () => void;
  handleDiscardGlobalChanges: () => void;
}

// Everything on this tab is a draft until "Save": the rules, the switch, the
// exception lists. The bar at the top says so and holds Save and Discard.
export function GlobalTab({
  globalLoading,
  globalSaveMessage,
  hasGlobalPendingChanges,
  effectiveGlobalEnabled,
  effectiveGlobalAllowPrivate,
  effectiveGlobalExceptionIPs,
  effectiveGlobalRules,
  updateGlobalIsPending,
  showGlobalAddForm,
  setShowGlobalAddForm,
  globalPattern,
  setGlobalPattern,
  globalMatchType,
  setGlobalMatchType,
  globalDescription,
  setGlobalDescription,
  setPendingGlobalEnabled,
  setPendingGlobalAllowPrivate,
  setPendingGlobalExceptionIPs,
  setPendingGlobalRules,
  globalExceptionHostnames,
  setPendingGlobalExceptionHostnames,
  globalDomains,
  handleSaveGlobalChanges,
  handleDiscardGlobalChanges,
}: GlobalTabProps) {
  const { t } = useTranslation(['waf', 'dnsEntries', 'common']);
  const confirm = useConfirm();
  // waf:write, as the domain field already reads it. A viewer reads the tab
  // with every control that would be refused disabled. (#222)
  const canWrite = globalDomains.canWrite;
  const noPermission = canWrite ? undefined : t('common:noPermission');

  if (globalLoading) {
    return (
      <Section aria-busy="true">
        <Skeleton className="h-5 w-48" />
        <Skeleton className="h-4 w-2/3" />
        <Skeleton className="h-10 w-full" />
      </Section>
    );
  }

  const templates: RuleTemplate[] = [
    { pattern: '/wp-admin', matchType: 'prefix', description: t('uriBlock.templates.wpAdmin') },
    { pattern: '/xmlrpc.php', matchType: 'exact', description: t('uriBlock.templates.xmlrpc') },
    { pattern: '/wp-login.php', matchType: 'exact', description: t('uriBlock.templates.wpLogin') },
    { pattern: '\\.php$', matchType: 'regex', description: t('uriBlock.templates.php') },
    { pattern: '/.env', matchType: 'prefix', description: t('uriBlock.templates.env') },
    { pattern: '/.git', matchType: 'prefix', description: t('uriBlock.templates.git') },
  ];

  const addRule = () => {
    if (!globalPattern.trim()) return;
    const newRule = {
      id: `temp-${Date.now()}`,
      pattern: globalPattern.trim(),
      match_type: globalMatchType,
      description: globalDescription.trim() || undefined,
      enabled: true,
    };
    setPendingGlobalRules([...effectiveGlobalRules, newRule]);
    setGlobalPattern('');
    setGlobalDescription('');
    setShowGlobalAddForm(false);
  };

  const removeRule = async (rule: GlobalURIBlock['rules'][number]) => {
    const ok = await confirm({
      title: t('uriBlock.confirmDelete'),
      description: <code className="font-mono break-all">{rule.pattern}</code>,
      confirmLabel: t('common:buttons.delete'),
      tone: 'danger',
    });
    if (ok) setPendingGlobalRules(effectiveGlobalRules.filter((r) => r.id !== rule.id));
  };

  return (
    <div className="flex flex-col gap-4">
      {globalSaveMessage && (
        <Notice tone={globalSaveMessage.type === 'success' ? 'success' : 'danger'} role={globalSaveMessage.type === 'success' ? 'status' : 'alert'}>
          {globalSaveMessage.message}
        </Notice>
      )}

      {hasGlobalPendingChanges && (
        <Notice
          tone="warning"
          role="status"
          action={
            <div className="flex items-center gap-2">
              <Button size="sm" variant="ghost" onClick={handleDiscardGlobalChanges} disabled={updateGlobalIsPending}>
                {t('common:buttons.discard')}
              </Button>
              <Button size="sm" variant="primary" onClick={handleSaveGlobalChanges} loading={updateGlobalIsPending}>
                {t('common:buttons.save')}
              </Button>
            </div>
          }
        >
          <span className="font-semibold">{t('uriBlock.global.unsavedChanges')}</span>
        </Notice>
      )}

      <Section
        title={t('uriBlock.global.title')}
        description={t('uriBlock.global.description')}
        level={2}
        action={
          <Switch
            checked={effectiveGlobalEnabled}
            onChange={setPendingGlobalEnabled}
            disabled={!canWrite}
            title={noPermission}
            aria-label={t('uriBlock.global.title')}
          />
        }
      >
        <div className="flex flex-col gap-3 border-t border-subtle pt-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-fg">
              {t('uriBlock.global.rules')} ({effectiveGlobalRules.length})
            </h3>
            <Button
              size="sm"
              variant="ghost"
              leadingIcon={<IconPlus />}
              aria-expanded={showGlobalAddForm}
              onClick={() => setShowGlobalAddForm(!showGlobalAddForm)}
              disabled={!canWrite}
              title={noPermission}
            >
              {t('uriBlock.addRule')}
            </Button>
          </div>

          {showGlobalAddForm && (
            <RuleForm
              pattern={globalPattern}
              onPatternChange={setGlobalPattern}
              matchType={globalMatchType}
              onMatchTypeChange={setGlobalMatchType}
              description={globalDescription}
              onDescriptionChange={setGlobalDescription}
              onAdd={addRule}
              templates={templates}
            />
          )}

          {effectiveGlobalRules.length === 0 ? (
            <p className="py-4 text-center text-sm text-fg-subtle">{t('uriBlock.noRules')}</p>
          ) : (
            <ul className="flex flex-col divide-y divide-subtle">
              {effectiveGlobalRules.map((rule) => (
                <RuleRow
                  key={rule.id}
                  matchType={rule.match_type}
                  pattern={rule.pattern}
                  description={rule.description}
                  enabled={rule.enabled}
                  badges={rule.id.startsWith('temp-') && <Badge tone="accent" className="shrink-0">{t('common:buttons.new')}</Badge>}
                >
                  {/* A rule's own exception IPs (#343) join the pending rules, saved with the rest. */}
                  <RuleExceptionIPs
                    ips={rule.exception_ips}
                    readOnly={!canWrite}
                    onSave={(ips) =>
                      setPendingGlobalRules(effectiveGlobalRules.map((r) => (r.id === rule.id ? { ...r, exception_ips: ips } : r)))
                    }
                  />
                  <Button
                    size="sm"
                    variant="danger"
                    leadingIcon={<IconTrash />}
                    onClick={() => removeRule(rule)}
                    disabled={!canWrite}
                    title={noPermission}
                  >
                    {t('common:buttons.delete')}
                  </Button>
                </RuleRow>
              ))}
            </ul>
          )}
        </div>
      </Section>

      <Section title={t('uriBlock.exceptionIPs')} description={t('uriBlock.global.exceptionIPsDesc')}>
        <ExceptionIPList
          ips={effectiveGlobalExceptionIPs}
          onAdd={(ip) => setPendingGlobalExceptionIPs([...effectiveGlobalExceptionIPs, ip])}
          onRemove={(ip) => setPendingGlobalExceptionIPs(effectiveGlobalExceptionIPs.filter((i) => i !== ip))}
          disabled={!canWrite}
        />
      </Section>

      {/* Global Exception Domains (#320) */}
      <Section>
        <DnsHostnamesField
          {...globalDomains}
          names={globalExceptionHostnames}
          onChange={setPendingGlobalExceptionHostnames}
          note={t('dnsEntries:notes.uriBlock')}
        />
      </Section>

      <Section>
        <label className={`flex items-start gap-3 ${canWrite ? 'cursor-pointer' : ''}`}>
          <Checkbox
            checked={effectiveGlobalAllowPrivate}
            onChange={(e) => setPendingGlobalAllowPrivate(e.target.checked)}
            disabled={!canWrite}
            title={noPermission}
            className="mt-px"
          />
          <span className="flex flex-col gap-0.5">
            <span className="text-sm font-semibold text-fg">{t('uriBlock.allowPrivateIPs')}</span>
            <span className="text-caption text-fg-subtle">{t('uriBlock.hostModal.allowPrivateIPsDesc')}</span>
          </span>
        </label>
      </Section>

      <Notice tone="info">
        <p className="font-semibold">{t('uriBlock.global.infoTitle')}</p>
        <p className="mt-0.5">{t('uriBlock.global.infoDesc')}</p>
      </Notice>
    </div>
  );
}
