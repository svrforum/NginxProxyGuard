import { useId, useState, useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  fetchWAFRules,
  fetchWAFPolicyHistory,
  disableWAFRule,
  enableWAFRule,
} from '../../api/waf';
import type {
  WAFHostConfig,
  WAFRuleCategory,
  WAFRule,
  WAFRuleExclusion,
  WAFExclusionScope,
} from '../../types/waf';
import { usePermissions } from '../../hooks/usePermissions';
import { HelpTip } from '../common/HelpTip';
import { formatDateTime } from '../../utils/dateTime';
import { Badge, Button, ErrorBanner, ModalHeader, ModalShell, ModalTabs, Spinner, Switch, Tab, useConfirm } from '../ui';
import { RuleBrowser } from '../rule-browser/RuleBrowser';
import { CategoryHeader, DetailPanel, PaneMessage, RuleIdBadge, RuleRow, RuleText, SeverityBadge } from '../rule-browser/RuleParts';
import { DisableReasonDialog } from '../rule-browser/DisableReasonDialog';
import { PolicyHistoryList } from '../rule-browser/PolicyHistoryList';
import { familyName, withoutControlRules } from './ruleFamilies';

export function WAFRulesModal({
  host,
  onClose,
}: {
  host: WAFHostConfig;
  onClose: () => void;
}) {
  const { t } = useTranslation('waf');
  const titleId = useId();
  const confirm = useConfirm();
  const { can } = usePermissions();
  const canWrite = can('waf:write');
  const [activeTab, setActiveTab] = useState<'rules' | 'history'>('rules');
  const [activeCategory, setActiveCategory] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [showDisabledOnly, setShowDisabledOnly] = useState(false);
  const [toggleError, setToggleError] = useState<string | null>(null);
  // While a question is open on top, Esc belongs to it, not to this dialog.
  const [asking, setAsking] = useState(false);
  const queryClient = useQueryClient();

  const rulesQuery = useQuery({
    queryKey: ['waf-rules', host.proxy_host_id],
    queryFn: () => fetchWAFRules(host.proxy_host_id),
  });

  const historyQuery = useQuery({
    queryKey: ['waf-policy-history', host.proxy_host_id],
    queryFn: () => fetchWAFPolicyHistory(host.proxy_host_id, 100),
    enabled: activeTab === 'history',
  });

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ['waf-rules', host.proxy_host_id] });
    queryClient.invalidateQueries({ queryKey: ['waf-hosts'] });
    queryClient.invalidateQueries({ queryKey: ['waf-policy-history', host.proxy_host_id] });
  };
  const showError = (err: unknown) => setToggleError(err instanceof Error ? err.message : '');

  const disableMutation = useMutation({
    mutationFn: ({ ruleId, category, description, reason }: {
      ruleId: number; category?: string; description?: string; reason?: string;
    }) => disableWAFRule(host.proxy_host_id, ruleId, {
      rule_id: ruleId, rule_category: category, rule_description: description, reason: reason,
    }),
    onSuccess: invalidate,
  });

  // Without a scope this drops every exemption on the rule, which is what the
  // toggle means. Passing one removes just that path or argument. (#286)
  const enableMutation = useMutation({
    mutationFn: ({ ruleId, scope }: { ruleId: number; scope?: { scope_type: WAFExclusionScope; scope_value?: string } }) =>
      enableWAFRule(host.proxy_host_id, ruleId, scope),
    onSuccess: invalidate,
    onError: showError,
  });

  const [disableModalRule, setDisableModalRule] = useState<{ rule: WAFRule; categoryName: string; } | null>(null);

  const ask = async (options: Parameters<typeof confirm>[0]) => {
    setAsking(true);
    try {
      return await confirm(options);
    } finally {
      setAsking(false);
    }
  };

  const handleToggleRule = async (rule: WAFRule, categoryName: string) => {
    setToggleError(null);
    if (rule.enabled) {
      setDisableModalRule({ rule, categoryName });
      return;
    }
    // The unscoped delete drops every exemption on the rule. Say so before
    // throwing away path exemptions the operator set up one at a time. (#286)
    const scoped = (rule.exclusions || []).filter((ex) => ex.scope_type && ex.scope_type !== 'host');
    if (
      scoped.length > 0 &&
      !(await ask({
        title: t('policyManager.enableRuleTitle', { id: rule.id }),
        description: t('policyManager.confirmDropScopes', { count: scoped.length }),
        confirmLabel: t('common:buttons.enable'),
        tone: 'danger',
      }))
    ) return;
    enableMutation.mutate({ ruleId: rule.id });
  };

  // Removing one narrow exemption must leave the rule's other scopes alone. (#286)
  const handleRemoveScope = (rule: WAFRule, exclusion: WAFRuleExclusion) => {
    setToggleError(null);
    enableMutation.mutate({
      ruleId: rule.id,
      scope: { scope_type: exclusion.scope_type, scope_value: exclusion.scope_value },
    });
  };

  const listed = useMemo(() => withoutControlRules(rulesQuery.data?.categories), [rulesQuery.data]);

  const filteredData = useMemo(() => {
    const query = searchQuery.toLowerCase();
    let totalRules = 0;
    let disabledRules = 0;
    const categories = listed.categories
      .map((cat) => {
        let rules = cat.rules || [];
        if (query) { rules = rules.filter((r) => r.id.toString().includes(query) || r.description?.toLowerCase().includes(query)); }
        // A rule with only a narrow exemption stays enabled, so filtering on
        // !enabled alone hid exactly the rows this filter exists to surface. (#286)
        if (showDisabledOnly) { rules = rules.filter((r) => !r.enabled || (r.exclusions?.length ?? 0) > 0); }
        totalRules += rules.length;
        disabledRules += rules.filter((r) => !r.enabled).length;
        return { ...cat, rules };
      })
      .filter((cat) => { if (activeCategory === 'all') return cat.rules && cat.rules.length > 0; return cat.id === activeCategory; });
    return { categories, totalRules, disabledRules };
  }, [listed, searchQuery, showDisabledOnly, activeCategory]);

  // The header pairs this with the unfiltered rule total, so it must be counted
  // over every rule — filteredData is narrowed by the search box. (#286)
  const totalDisabledRules = useMemo(
    () => listed.categories.reduce(
      (n, cat) => n + (cat.rules ?? []).filter((r) => !r.enabled).length, 0
    ),
    [listed]
  );

  const handleBulkDisable = async (categoryId: string) => {
    const category = listed.categories.find((c) => c.id === categoryId);
    if (!category?.rules) return;
    setToggleError(null);
    const toDisable = category.rules.filter((r) => r.enabled);
    if (
      !(await ask({
        title: t('policyManager.confirmBulkDisable', { count: toDisable.length }),
        description: familyName(t, category.id, category.name),
        confirmLabel: t('policyManager.bulkDisable'),
        tone: 'danger',
      }))
    ) return;
    toDisable.forEach((rule) => {
      disableMutation.mutate(
        { ruleId: rule.id, category: category.name, description: rule.description },
        { onError: showError },
      );
    });
  };

  const handleBulkEnable = (categoryId: string) => {
    const category = listed.categories.find((c) => c.id === categoryId);
    if (!category?.rules) return;
    setToggleError(null);
    category.rules.filter((r) => !r.enabled).forEach((rule) => { enableMutation.mutate({ ruleId: rule.id }); });
  };

  const isPending = disableMutation.isPending || enableMutation.isPending;
  const hostName = (host.proxy_host_name !== 'Unnamed Host' && host.proxy_host_name) || t('policyManager.unnamedHost');

  return (
    <>
      <ModalShell
        isOpen
        onClose={disableModalRule || asking ? () => {} : onClose}
        labelledById={titleId}
        panelClassName="max-w-6xl h-[90dvh]"
        bodyScroll
      >
        <ModalHeader
          titleId={titleId}
          title={t('policyManager.title', { name: hostName })}
          subtitle={t('policyManager.subtitle', { total: listed.categories.reduce((n, c) => n + c.rule_count, 0), disabled: totalDisabledRules })}
          onClose={onClose}
          closeLabel={t('common:buttons.close')}
        />
        <ModalTabs aria-label={t('policyManager.title', { name: hostName })}>
          <Tab selected={activeTab === 'rules'} onClick={() => setActiveTab('rules')}>{t('policyManager.tabs.rules')}</Tab>
          <Tab selected={activeTab === 'history'} onClick={() => setActiveTab('history')}>{t('policyManager.tabs.history')}</Tab>
        </ModalTabs>

        <div className="flex min-h-0 flex-1 flex-col border-t border-subtle">
          {activeTab === 'rules' ? (
            <>
              {toggleError !== null && (
                <div className="shrink-0 px-5 pt-3">
                  <ErrorBanner title={t('common:messages.updateFailed')} detail={toggleError || undefined} onDismiss={() => setToggleError(null)} />
                </div>
              )}
              <RuleBrowser
                height="fill"
                search={searchQuery}
                onSearch={setSearchQuery}
                searchPlaceholder={t('policyManager.searchPlaceholder')}
                disabledOnly={showDisabledOnly}
                onDisabledOnly={setShowDisabledOnly}
                disabledOnlyLabel={
                  <span className="inline-flex items-center">
                    {t('policyManager.showDisabledOnly')}
                    <HelpTip contentKey="help.policyManager.showDisabledOnly" ns="waf" />
                  </span>
                }
                countText={
                  <>
                    {t('policyManager.showingCount', { count: filteredData.totalRules })}
                    {filteredData.disabledRules > 0 && (
                      <span className="ms-1">{t('policyManager.disabledCount', { count: filteredData.disabledRules })}</span>
                    )}
                    {listed.hidden > 0 && <span className="ms-1">{t('policyManager.hiddenControl', { count: listed.hidden })}</span>}
                  </>
                }
                allLabel={t('policyManager.allCategories')}
                categories={listed.categories.map((cat) => ({
                  id: cat.id,
                  name: familyName(t, cat.id, cat.name),
                  ruleCount: cat.rule_count,
                  disabledCount: cat.rules?.filter((r) => !r.enabled).length || 0,
                }))}
                activeCategory={activeCategory}
                onCategory={setActiveCategory}
                ruleCountLabel={(count) => t('policyManager.ruleCount', { count })}
              >
                {rulesQuery.isLoading ? (
                  <PaneMessage>
                    <Spinner size={20} />
                  </PaneMessage>
                ) : rulesQuery.error ? (
                  <div className="p-5">
                    <ErrorBanner title={t('policyManager.loadError')} onRetry={() => rulesQuery.refetch()} />
                  </div>
                ) : filteredData.categories.length === 0 ? (
                  <PaneMessage>{searchQuery ? t('policyManager.noResults') : t('policyManager.empty')}</PaneMessage>
                ) : (
                  filteredData.categories.map((category) => (
                    <CategoryRulesSection
                      key={category.id}
                      category={category}
                      onToggleRule={(rule) => handleToggleRule(rule, category.name)}
                      onRemoveScope={handleRemoveScope}
                      onBulkDisable={() => handleBulkDisable(category.id)}
                      onBulkEnable={() => handleBulkEnable(category.id)}
                      isPending={isPending}
                      canWrite={canWrite}
                      showCategoryHeader={activeCategory === 'all'}
                    />
                  ))
                )}
              </RuleBrowser>
            </>
          ) : (
            <PolicyHistoryList
              height="fill"
              items={historyQuery.data?.history || []}
              isLoading={historyQuery.isLoading}
              error={historyQuery.error}
              onRetry={() => historyQuery.refetch()}
              keys="policyManager.history"
            />
          )}
        </div>

      </ModalShell>

      {/* Next to the dialog, not inside its panel: see DisableReasonDialog. */}
      <DisableReasonDialog
        open={!!disableModalRule}
        title={t('disableModal.title')}
        ruleId={disableModalRule?.rule.id}
        category={disableModalRule?.categoryName}
        description={disableModalRule?.rule.description || t('policyManager.noDescription')}
        reasonLabel={t('disableModal.reasonLabel')}
        optionalLabel={t('disableModal.optional')}
        placeholder={t('disableModal.reasonPlaceholder')}
        cancelLabel={t('disableModal.cancel')}
        confirmLabel={t('disableModal.confirm')}
        discard={{ title: t('disableModal.discardConfirm'), confirmLabel: t('disableModal.discard') }}
        onConfirm={(reason) =>
          disableModalRule
            ? disableMutation.mutateAsync({
                ruleId: disableModalRule.rule.id,
                category: disableModalRule.categoryName,
                description: disableModalRule.rule.description,
                reason,
              })
            : Promise.resolve()
        }
        onClose={() => setDisableModalRule(null)}
      />
    </>
  );
}

function CategoryRulesSection({ category, onToggleRule, onRemoveScope, onBulkDisable, onBulkEnable, isPending, canWrite, showCategoryHeader }: {
  category: WAFRuleCategory; onToggleRule: (rule: WAFRule) => void; onRemoveScope: (rule: WAFRule, exclusion: WAFRuleExclusion) => void; onBulkDisable: () => void; onBulkEnable: () => void; isPending: boolean; canWrite: boolean; showCategoryHeader: boolean;
}) {
  const { t } = useTranslation('waf');
  const [isExpanded, setIsExpanded] = useState(true);
  const enabledCount = category.rules?.filter((r) => r.enabled).length || 0;
  const disabledCount = (category.rules?.length || 0) - enabledCount;
  const noPermission = canWrite ? undefined : t('common:noPermission');

  return (
    <section aria-label={familyName(t, category.id, category.name)}>
      {showCategoryHeader && (
        <CategoryHeader
          name={familyName(t, category.id, category.name)}
          meta={
            <>
              {t('policyManager.ruleCount', { count: category.rules?.length || 0 })}
              {disabledCount > 0 && <span className="ms-1">{t('policyManager.disabledCount', { count: disabledCount })}</span>}
            </>
          }
          expanded={isExpanded}
          onToggle={() => setIsExpanded(!isExpanded)}
          actions={
            <>
              {disabledCount > 0 && (
                <Button size="sm" variant="ghost" onClick={onBulkEnable} disabled={isPending || !canWrite} title={noPermission}>
                  {t('policyManager.bulkEnable')}
                </Button>
              )}
              {enabledCount > 0 && (
                <Button size="sm" variant="danger" onClick={onBulkDisable} disabled={isPending || !canWrite} title={noPermission}>
                  {t('policyManager.bulkDisable')}
                </Button>
              )}
            </>
          }
        />
      )}
      {(!showCategoryHeader || isExpanded) && (
        <ul>
          {category.rules?.map((rule) => (
            <HostRuleRow
              key={rule.id}
              rule={rule}
              onToggle={() => onToggleRule(rule)}
              onRemoveScope={(ex) => onRemoveScope(rule, ex)}
              isPending={isPending}
              canWrite={canWrite}
            />
          ))}
        </ul>
      )}
    </section>
  );
}

function HostRuleRow({ rule, onToggle, onRemoveScope, isPending, canWrite }: { rule: WAFRule; onToggle: () => void; onRemoveScope: (exclusion: WAFRuleExclusion) => void; isPending: boolean; canWrite: boolean; }) {
  const { t, i18n } = useTranslation('waf');
  const formatDate = (dateStr: string) => formatDateTime(dateStr, { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' }, i18n.language);
  // A uri/param exemption narrows the rule instead of switching it off, so it
  // gets its own list rather than being folded into the disabled state. (#286)
  // An empty scope_type is a legacy host-wide row, not a narrow exemption —
  // the API and the config template both read it that way. (#286)
  const scopedExclusions = (rule.exclusions || []).filter((ex) => ex.scope_type && ex.scope_type !== 'host');
  const noPermission = canWrite ? undefined : t('common:noPermission');

  const details = (rule.exclusion || rule.global_exclusion || scopedExclusions.length > 0) && (
    <>
      {rule.exclusion && !rule.globally_disabled && (
        <DetailPanel
          title={t('policyManager.exclusionInfo')}
          items={[
            { label: t('policyManager.disabledAt'), value: formatDate(rule.exclusion.created_at) },
            { label: t('policyManager.reason'), value: rule.exclusion.reason },
            { label: t('policyManager.disabledBy'), value: rule.exclusion.disabled_by },
            { label: t('policyManager.category'), value: rule.exclusion.rule_category },
          ]}
        />
      )}
      {scopedExclusions.length > 0 && !rule.globally_disabled && (
        <DetailPanel title={t('policyManager.scopedExclusions')} items={[]}>
          <p className="mb-2 text-caption text-fg-muted">{t('policyManager.scopedExclusionsHint')}</p>
          <ul className="flex flex-col gap-1.5">
            {scopedExclusions.map((ex) => (
              <li key={ex.id} className="surface flex items-center justify-between gap-3 rounded-control-sm bg-surface px-2.5 py-1.5">
                <div className="min-w-0">
                  <p className="flex min-w-0 items-center gap-2">
                    <Badge className="shrink-0">{t(ex.scope_type === 'param' ? 'policyManager.scopeParam' : 'policyManager.scopePath')}</Badge>
                    <span className="font-mono text-caption break-all text-fg">{ex.scope_value}</span>
                  </p>
                  {ex.reason && <p className="mt-0.5 truncate text-caption text-fg-subtle" title={ex.reason}>{ex.reason}</p>}
                </div>
                <Button size="sm" variant="ghost" onClick={() => onRemoveScope(ex)} disabled={isPending || !canWrite} title={noPermission}>
                  {t('policyManager.removeScope')}
                </Button>
              </li>
            ))}
          </ul>
        </DetailPanel>
      )}
      {rule.global_exclusion && (
        <DetailPanel
          title={t('global.exclusionInfo')}
          items={[
            { label: t('policyManager.disabledAt'), value: formatDate(rule.global_exclusion.created_at) },
            { label: t('policyManager.reason'), value: rule.global_exclusion.reason },
            { label: t('policyManager.disabledBy'), value: rule.global_exclusion.disabled_by },
          ]}
        />
      )}
    </>
  );

  return (
    <RuleRow
      muted={rule.globally_disabled || !rule.enabled}
      summary={
        <>
          <RuleIdBadge>{rule.id}</RuleIdBadge>
          <RuleText text={rule.description} fallback={t('policyManager.noDescription')} />
          {scopedExclusions.length > 0 && !rule.globally_disabled && (
            <Badge className="shrink-0">{t('policyManager.partialExclusions', { count: scopedExclusions.length })}</Badge>
          )}
          {rule.severity && !rule.globally_disabled && <SeverityBadge severity={rule.severity} />}
        </>
      }
      control={
        rule.globally_disabled ? (
          // Switched off for every host: this dialog cannot turn it back on.
          <Badge>{t('global.history.disabled')}</Badge>
        ) : (
          <Switch
            checked={rule.enabled}
            onChange={onToggle}
            disabled={isPending || !canWrite}
            aria-label={`${rule.id} ${rule.description ?? ''}`.trim()}
            title={noPermission}
          />
        )
      }
      details={details || undefined}
    />
  );
}
