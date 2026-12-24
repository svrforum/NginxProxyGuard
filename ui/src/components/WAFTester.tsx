import { useState, useEffect } from 'react';
import { useQuery, useMutation } from '@tanstack/react-query';
import { fetchAttackPatterns, testAttack, testAllAttacks, WAFTestResult, AttackPattern } from '../api/waf-test';
import type { ProxyHost } from '../types/proxy-host';
import { useTranslation } from 'react-i18next';
import { usePermissions } from '../hooks/usePermissions';
import { HelpTip } from './common/HelpTip';
import { formatHostPort } from './common/hostPort';
import { ALL_PROXY_HOSTS_KEY, fetchAllProxyHosts } from './waf-settings/allProxyHosts';
import {
  Badge,
  Button,
  ErrorBanner,
  Field,
  Input,
  List,
  ListRow,
  Notice,
  PageHeader,
  Section,
  Select,
  Spinner,
  StatCard,
} from './ui';

/** The WAF as it runs: a host that inherits the global WAF counts (#369). */
const wafOn = (h: ProxyHost) => h.waf_effective?.enabled ?? h.waf_enabled;
const wafMode = (h: ProxyHost) => h.waf_effective?.mode ?? h.waf_mode;

function ResultBadge({ result }: { result: WAFTestResult }) {
  const { t } = useTranslation('waf');
  if (result.error) return <Badge title={result.error}>{t(result.code === 'refuses_anyway' ? 'tester.result.unclear' : 'tester.result.noAnswer')}</Badge>;
  // Blocked is what the test hopes for; an attack that passes needs attention.
  return result.blocked ? (
    <Badge tone="success" dot>{t('tester.result.blocked', { code: result.status_code })}</Badge>
  ) : (
    <Badge tone="danger" dot>{t('tester.result.passed', { code: result.status_code })}</Badge>
  );
}

interface PatternRowProps {
  pattern: AttackPattern;
  onTest: () => void;
  testing: boolean;
  disabled: boolean;
  disabledReason?: string;
  result?: WAFTestResult;
}

function PatternRow({ pattern, onTest, testing, disabled, disabledReason, result }: PatternRowProps) {
  const { t } = useTranslation('waf');
  const name = t(`tester.attacks.${pattern.id}.name`, { defaultValue: pattern.description });
  return (
    <ListRow as="li" interactive={false} className="flex-wrap gap-x-4 gap-y-2">
      <div className="min-w-0 flex-1 basis-64">
        <div className="flex flex-wrap items-center gap-2">
          <Badge>{t(`tester.attacks.${pattern.id}.kind`, { defaultValue: pattern.category })}</Badge>
          <span className="font-mono text-caption text-fg-subtle">{pattern.id}</span>
        </div>
        <p className="mt-1 font-medium text-fg">{name}</p>
      </div>
      <div className="flex shrink-0 items-center gap-3">
        {result && (
          <>
            <ResultBadge result={result} />
            <span className="text-caption text-fg-subtle tabular-nums">{result.response_time_ms}ms</span>
          </>
        )}
        <Button size="sm" onClick={onTest} loading={testing} disabled={disabled} title={disabledReason} aria-label={`${t('tester.patterns.test')}: ${name}`}>
          {testing ? t('tester.patterns.testing') : t('tester.patterns.test')}
        </Button>
      </div>
    </ListRow>
  );
}

export function WAFTester() {
  const { t } = useTranslation('waf');
  // Sending a test is waf:write; a read-only role sees the page with the buttons off.
  const { can } = usePermissions();
  const canTest = can('waf:write');
  const noPermission = canTest ? undefined : t('common:noPermission');
  // Empty: NPG's own nginx is asked for the host.
  const [targetUrl, setTargetUrl] = useState('');
  const [hostHeader, setHostHeader] = useState('');
  const [selectedHostId, setSelectedHostId] = useState<string>('');
  const [results, setResults] = useState<Record<string, WAFTestResult>>({});
  const [testingId, setTestingId] = useState<string | null>(null);
  const [testError, setTestError] = useState<string | null>(null);

  // Every host for the picker: the API pages at 100.
  const proxyHostsQuery = useQuery({
    queryKey: ALL_PROXY_HOSTS_KEY,
    queryFn: fetchAllProxyHosts,
  });
  const enabledHosts: ProxyHost[] = proxyHostsQuery.data?.filter((h) => h.enabled) ?? [];
  const wafEnabledHosts = enabledHosts.filter(wafOn);
  const wafDisabledHosts = enabledHosts.filter((h) => !wafOn(h));
  const selectedHost = selectedHostId ? proxyHostsQuery.data?.find((h) => h.id === selectedHostId) : undefined;

  // Update host header when a proxy host is selected
  useEffect(() => {
    if (selectedHost && selectedHost.domain_names.length > 0) {
      setHostHeader(selectedHost.domain_names[0]);
    }
  }, [selectedHost]);

  const patternsQuery = useQuery({
    queryKey: ['attack-patterns'],
    queryFn: fetchAttackPatterns,
  });

  const testMutation = useMutation({
    mutationFn: ({ attackType }: { attackType: string }) =>
      testAttack(targetUrl, attackType, hostHeader || undefined),
    onSuccess: (result) => {
      setResults((prev) => ({ ...prev, [result.attack_type]: result }));
      setTestingId(null);
    },
    onError: (err) => {
      setTestingId(null);
      setTestError(err instanceof Error ? err.message : '');
    },
  });

  const testAllMutation = useMutation({
    mutationFn: () => testAllAttacks(targetUrl, hostHeader || undefined),
    onSuccess: (resultList) => {
      const newResults: Record<string, WAFTestResult> = {};
      resultList.forEach((r) => {
        newResults[r.attack_type] = r;
      });
      setResults(newResults);
    },
    onError: (err) => setTestError(err instanceof Error ? err.message : ''),
  });

  const handleTest = (attackType: string) => {
    setTestError(null);
    setTestingId(attackType);
    testMutation.mutate({ attackType });
  };

  const handleTestAll = () => {
    setTestError(null);
    setResults({});
    testAllMutation.mutate();
  };

  // Calculate stats
  const resultList = Object.values(results);
  const totalTests = resultList.length;
  const blockedCount = resultList.filter((r) => r.blocked).length;
  const unanswered = resultList.filter((r) => r.error);
  const passedCount = totalTests - blockedCount - unanswered.length;
  const nothingToTest = !targetUrl && !hostHeader;

  const helpLabel = (label: string, helpKey: string) => (
    <span className="inline-flex items-center">
      {label}
      <HelpTip contentKey={helpKey} ns="waf" />
    </span>
  );

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title={t('navigation:sidebar.items.tester')}
        description={
          <>
            {t('tester.description')} <span className="font-semibold text-warning">{t('tester.warning')}</span>
          </>
        }
      />

      {/* Target */}
      <Section>
        <Field
          label={helpLabel(t('tester.selectHost'), 'help.tester.selectHost')}
          hint={wafEnabledHosts.length === 0 && enabledHosts.length > 0 ? t('tester.noWafHosts') : undefined}
        >
          <Select value={selectedHostId} onChange={(e) => setSelectedHostId(e.target.value)}>
            <option value="">{t('tester.selectHostPlaceholder')}</option>
            {wafEnabledHosts.length > 0 && (
              <optgroup label={t('tester.wafEnabledGroup')}>
                {wafEnabledHosts.map((host) => (
                  <option key={host.id} value={host.id}>
                    {host.domain_names[0]} {wafMode(host) === 'blocking' ? t('tester.options.blocking') : t('tester.options.detection')}
                  </option>
                ))}
              </optgroup>
            )}
            {wafDisabledHosts.length > 0 && (
              <optgroup label={t('tester.wafDisabledGroup')}>
                {wafDisabledHosts.map((host) => (
                  <option key={host.id} value={host.id}>
                    {host.domain_names[0]} {t('tester.options.noWaf')}
                  </option>
                ))}
              </optgroup>
            )}
          </Select>
        </Field>

        <div className="grid gap-x-6 gap-y-5 md:grid-cols-2">
          <Field label={helpLabel(t('tester.targetUrl'), 'help.tester.targetUrl')} hint={t('tester.targetUrlHelp')}>
            <Input
              type="text"
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="https://app.example.com"
              spellCheck={false}
            />
          </Field>
          <Field label={helpLabel(t('tester.hostHeader'), 'help.tester.hostHeader')} hint={t('tester.hostHeaderHelp')}>
            <Input
              type="text"
              value={hostHeader}
              onChange={(e) => {
                setHostHeader(e.target.value);
                setSelectedHostId(''); // Clear selection when manually editing
              }}
              placeholder="example.com"
              spellCheck={false}
            />
          </Field>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-subtle pt-4">
          {/* Selected host info */}
          <div className="flex min-w-0 flex-1 basis-64 flex-wrap items-center gap-x-3 gap-y-1.5 text-sm">
            {selectedHost && (
              <>
                <span className="min-w-0 text-fg-muted">
                  <strong className="font-semibold text-fg">{t('tester.target')}</strong>{' '}
                  <span className="break-all">{selectedHost.domain_names.join(', ')}</span>
                </span>
                {wafOn(selectedHost) ? (
                  wafMode(selectedHost) === 'blocking' ? (
                    <Badge tone="success" dot>{t('tester.status.blocking')}</Badge>
                  ) : (
                    <Badge tone="warning" dot>{t('tester.status.detection')}</Badge>
                  )
                ) : (
                  <Badge tone="danger" dot>{t('tester.status.disabled')}</Badge>
                )}
                <span className="font-mono text-caption break-all text-fg-subtle">
                  → {selectedHost.forward_scheme}://{formatHostPort(selectedHost.forward_host, selectedHost.forward_port)}
                </span>
              </>
            )}
          </div>
          <Button
            variant="primary"
            onClick={handleTestAll}
            loading={testAllMutation.isPending}
            disabled={!canTest || nothingToTest}
            title={noPermission}
          >
            {testAllMutation.isPending ? t('tester.testingAll') : t('tester.testAll')}
          </Button>
        </div>
      </Section>

      {testError !== null && (
        <ErrorBanner title={t('tester.requestFailed')} detail={testError || undefined} onDismiss={() => setTestError(null)} />
      )}

      {unanswered.length > 0 && (
        unanswered[0].code === 'refuses_anyway'
          ? <ErrorBanner title={t('tester.refusesAnyway', { code: unanswered[0].status_code })} />
          : <ErrorBanner title={t('tester.unreachable')} detail={targetUrl ? undefined : unanswered[0].error} />
      )}

      {/* Results Summary: plain numbers, the tone sits on each result badge */}
      {totalTests > 0 && (
        <div className="grid grid-cols-3 gap-3">
          <StatCard label={t('tester.stats.total')} value={totalTests} />
          <StatCard label={t('tester.stats.blocked')} value={blockedCount} />
          <StatCard label={t('tester.stats.passed')} value={passedCount} tone={passedCount > 0 ? 'danger' : 'default'} />
        </div>
      )}

      {/* Attack Patterns */}
      <section aria-labelledby="waf-tester-patterns" className="flex flex-col gap-3">
        <h2 id="waf-tester-patterns" className="text-base font-bold text-fg">{t('tester.patterns.title')}</h2>
        {patternsQuery.isLoading ? (
          <Section aria-busy="true">
            <p className="flex items-center gap-2 py-6 text-sm text-fg-subtle">
              <Spinner size={18} />
              {t('tester.patterns.loading')}
            </p>
          </Section>
        ) : patternsQuery.isError ? (
          <ErrorBanner title={t('common:messages.loadingError')} onRetry={() => patternsQuery.refetch()} />
        ) : (
          <List as="ul">
            {patternsQuery.data?.map((pattern) => (
              <PatternRow
                key={pattern.id}
                pattern={pattern}
                onTest={() => handleTest(pattern.id)}
                testing={testingId === pattern.id || testAllMutation.isPending}
                disabled={!canTest || nothingToTest}
                disabledReason={noPermission}
                result={results[pattern.id]}
              />
            ))}
          </List>
        )}
      </section>

      <Notice tone="info">
        <p className="font-semibold">{t('tester.modeInfo.title')}</p>
        <p className="mt-0.5">{t('tester.modeInfo.blocking')}</p>
        <p>{t('tester.modeInfo.detection')}</p>
        <p>{t('tester.modeInfo.configure')}</p>
      </Notice>
    </div>
  );
}
