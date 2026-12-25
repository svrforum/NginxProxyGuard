import { useState, useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  fetchGlobalWAFRules,
  fetchGlobalWAFPolicyHistory,
  disableGlobalWAFRule,
  enableGlobalWAFRule,
} from '../../api/waf';
import type { GlobalWAFRule, GlobalWAFRuleCategory } from '../../types/waf';
import { usePermissions } from '../../hooks/usePermissions';
import { formatDateTime } from '../../utils/dateTime';
import { Badge, Card, CardHeader, ErrorBanner, Spinner, Switch, Tab, Tabs } from '../ui';
import { RuleBrowser } from '../rule-browser/RuleBrowser';
import { CategoryHeader, DetailPanel, PaneMessage, RuleIdBadge, RuleRow, RuleText } from '../rule-browser/RuleParts';
import { DisableReasonDialog } from '../rule-browser/DisableReasonDialog';
import { PolicyHistoryList } from '../rule-browser/PolicyHistoryList';
import { familyName, withoutControlRules } from './ruleFamilies';

export function GlobalWAFSettings() {
  const { t, i18n } = useTranslation('waf');
  const { can } = usePermissions();
  const canWrite = can('waf:write');
  const [activeTab, setActiveTab] = useState<'rules' | 'history'>('rules');
  const [activeCategory, setActiveCategory] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [showDisabledOnly, setShowDisabledOnly] = useState(false);
  const [toggleError, setToggleError] = useState<string | null>(null);
  const queryClient = useQueryClient();

  const rulesQuery = useQuery({
    queryKey: ['global-waf-rules'],
    queryFn: fetchGlobalWAFRules,
  });

  const historyQuery = useQuery({
    queryKey: ['global-waf-policy-history'],
    queryFn: () => fetchGlobalWAFPolicyHistory(100),
    enabled: activeTab === 'history',
  });

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ['global-waf-rules'] });
    queryClient.invalidateQueries({ queryKey: ['global-waf-policy-history'] });
    queryClient.invalidateQueries({ queryKey: ['waf-rules'] });
    queryClient.invalidateQueries({ queryKey: ['waf-hosts'] });
  };

  const disableMutation = useMutation({
    mutationFn: ({ ruleId, category, description, reason }: {
      ruleId: number;
      category?: string;
      description?: string;
      reason?: string;
    }) =>
      disableGlobalWAFRule(ruleId, {
        rule_id: ruleId,
        rule_category: category,
        rule_description: description,
        reason: reason,
      }),
    onSuccess: invalidate,
  });

  const enableMutation = useMutation({
    mutationFn: (ruleId: number) => enableGlobalWAFRule(ruleId),
    onSuccess: invalidate,
    // A switch that fails used to snap back without a word.
    onError: (err) => setToggleError(err instanceof Error ? err.message : ''),
  });

  const [disableModalRule, setDisableModalRule] = useState<{
    rule: GlobalWAFRule;
    categoryName: string;
  } | null>(null);

  const handleToggleRule = (rule: GlobalWAFRule, categoryName: string) => {
    setToggleError(null);
    if (!rule.globally_disabled) {
      setDisableModalRule({ rule, categoryName });
    } else {
      enableMutation.mutate(rule.id);
    }
  };

  const listed = useMemo(() => withoutControlRules(rulesQuery.data?.categories), [rulesQuery.data]);

  const filteredData = useMemo(() => {
    const query = searchQuery.toLowerCase();
    let totalRules = 0;
    let disabledRules = 0;
    const categories = listed.categories
      .map((cat) => {
        let rules = cat.rules || [];
        if (query) {
          rules = rules.filter(
            (r) => r.id.toString().includes(query) || r.description?.toLowerCase().includes(query)
          );
        }
        if (showDisabledOnly) {
          rules = rules.filter((r) => r.globally_disabled);
        }
        totalRules += rules.length;
        disabledRules += rules.filter((r) => r.globally_disabled).length;
        return { ...cat, rules };
      })
      .filter((cat) => {
        if (activeCategory === 'all') return cat.rules && cat.rules.length > 0;
        return cat.id === activeCategory;
      });
    return { categories, totalRules, disabledRules };
  }, [listed, searchQuery, showDisabledOnly, activeCategory]);

  const isPending = disableMutation.isPending || enableMutation.isPending;

  const formatDate = (dateStr: string) => {
    return formatDateTime(dateStr, {
      year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit',
    }, i18n.language);
  };

  return (
    <Card padding="none">
      <CardHeader
        className="px-5 pt-[18px]"
        title={t('global.title')}
        description={t('global.ruleCount', { total: listed.categories.reduce((n, c) => n + c.rule_count, 0), disabled: rulesQuery.data?.global_exclusions?.length || 0 })}
      />
      <Tabs className="mt-2 px-3.5" aria-label={t('global.title')}>
        <Tab selected={activeTab === 'rules'} onClick={() => setActiveTab('rules')}>
          {t('policyManager.tabs.rules')}
        </Tab>
        <Tab selected={activeTab === 'history'} onClick={() => setActiveTab('history')}>
          {t('policyManager.tabs.history')}
        </Tab>
      </Tabs>

      {activeTab === 'rules' ? (
        <>
          {toggleError !== null && (
            <div className="px-5 pt-3">
              <ErrorBanner
                title={t('common:messages.updateFailed')}
                detail={toggleError || undefined}
                onDismiss={() => setToggleError(null)}
              />
            </div>
          )}
          <RuleBrowser
            search={searchQuery}
            onSearch={setSearchQuery}
            searchPlaceholder={t('policyManager.searchPlaceholder')}
            disabledOnly={showDisabledOnly}
            onDisabledOnly={setShowDisabledOnly}
            disabledOnlyLabel={t('global.showDisabledOnly')}
            countText={
              <>
                {t('policyManager.showingCount', { count: filteredData.totalRules })}
                {filteredData.disabledRules > 0 && (
                  <span className="ms-1">{t('global.globallyDisabled', { count: filteredData.disabledRules })}</span>
                )}
                {listed.hidden > 0 && <span className="ms-1">{t('policyManager.hiddenControl', { count: listed.hidden })}</span>}
              </>
            }
            allLabel={t('policyManager.allCategories')}
            categories={listed.categories.map((cat) => ({
              id: cat.id,
              name: familyName(t, cat.id, cat.name),
              ruleCount: cat.rule_count,
              disabledCount: cat.rules?.filter((r) => r.globally_disabled).length || 0,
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
                <GlobalCategoryRulesSection
                  key={category.id}
                  category={category}
                  onToggleRule={(rule) => handleToggleRule(rule, category.name)}
                  isPending={isPending}
                  canWrite={canWrite}
                  showCategoryHeader={activeCategory === 'all'}
                  formatDate={formatDate}
                />
              ))
            )}
          </RuleBrowser>
        </>
      ) : (
        <PolicyHistoryList
          items={historyQuery.data?.history || []}
          isLoading={historyQuery.isLoading}
          error={historyQuery.error}
          onRetry={() => historyQuery.refetch()}
          keys="global.history"
          globalBadge={t('global.badge')}
        />
      )}

      <DisableReasonDialog
        open={!!disableModalRule}
        title={t('global.disableModal.title')}
        warning={t('global.disableModal.warning')}
        ruleId={disableModalRule?.rule.id}
        category={disableModalRule?.categoryName}
        description={disableModalRule?.rule.description || t('policyManager.noDescription')}
        reasonLabel={t('disableModal.reasonLabel')}
        optionalLabel={t('disableModal.optional')}
        placeholder={t('global.disableModal.reasonPlaceholder')}
        cancelLabel={t('disableModal.cancel')}
        confirmLabel={t('global.disableModal.confirm')}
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
    </Card>
  );
}

function GlobalCategoryRulesSection({
  category, onToggleRule, isPending, canWrite, showCategoryHeader, formatDate,
}: {
  category: GlobalWAFRuleCategory;
  onToggleRule: (rule: GlobalWAFRule) => void;
  isPending: boolean;
  canWrite: boolean;
  showCategoryHeader: boolean;
  formatDate: (dateStr: string) => string;
}) {
  const { t } = useTranslation('waf');
  const [isExpanded, setIsExpanded] = useState(true);
  const enabledCount = category.rules?.filter((r) => !r.globally_disabled).length || 0;
  const disabledCount = (category.rules?.length || 0) - enabledCount;

  return (
    <section aria-label={familyName(t, category.id, category.name)}>
      {showCategoryHeader && (
        <CategoryHeader
          name={familyName(t, category.id, category.name)}
          meta={
            <>
              {t('policyManager.ruleCount', { count: category.rules?.length || 0 })}
              {disabledCount > 0 && <span className="ms-1">{t('global.globallyDisabled', { count: disabledCount })}</span>}
            </>
          }
          expanded={isExpanded}
          onToggle={() => setIsExpanded(!isExpanded)}
        />
      )}
      {(!showCategoryHeader || isExpanded) && (
        <ul>
          {category.rules?.map((rule) => (
            <RuleRow
              key={rule.id}
              muted={rule.globally_disabled}
              summary={
                <>
                  <RuleIdBadge>{rule.id}</RuleIdBadge>
                  <RuleText text={rule.description} fallback={t('policyManager.noDescription')} />
                  {rule.globally_disabled && <Badge className="shrink-0">{t('global.history.disabled')}</Badge>}
                </>
              }
              control={
                <Switch
                  checked={!rule.globally_disabled}
                  onChange={() => onToggleRule(rule)}
                  disabled={isPending || !canWrite}
                  aria-label={`${rule.id} ${rule.description ?? ''}`.trim()}
                  title={canWrite ? undefined : t('common:noPermission')}
                />
              }
              details={
                rule.global_exclusion && (
                  <DetailPanel
                    title={t('global.exclusionInfo')}
                    items={[
                      { label: t('policyManager.disabledAt'), value: formatDate(rule.global_exclusion.created_at) },
                      { label: t('policyManager.reason'), value: rule.global_exclusion.reason },
                      { label: t('policyManager.disabledBy'), value: rule.global_exclusion.disabled_by },
                    ]}
                  />
                )
              }
            />
          ))}
        </ul>
      )}
    </section>
  );
}
