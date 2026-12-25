import { useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { fetchWAFHostConfigs } from '../api/waf';
import type { WAFHostConfig } from '../types/waf';
import { HelpTip } from './common/HelpTip';
import { GlobalWAFSettings } from './waf-settings/GlobalWAFSettings';
import { RuleOverview } from './waf-settings/RuleOverview';
import { WAFRulesModal } from './waf-settings/WAFRulesModal';
import {
  Badge,
  Button,
  Card,
  EmptyState,
  ErrorBanner,
  Notice,
  IconShield,
  List,
  ListRow,
  PageHeader,
  SearchInput,
  Section,
  SegmentedControl,
  Spinner,
  buttonClasses,
} from './ui';

type Scope = 'global' | 'hosts';

export function WAFSettings() {
  const { t } = useTranslation('waf');
  const [mainTab, setMainTab] = useState<Scope>('global');
  const [selectedHost, setSelectedHost] = useState<WAFHostConfig | null>(null);
  const [search, setSearch] = useState('');
  const [browsing, setBrowsing] = useState(false);

  const hostsQuery = useQuery({
    queryKey: ['waf-hosts'],
    queryFn: fetchWAFHostConfigs,
  });

  const hosts = useMemo(() => {
    const all = hostsQuery.data?.hosts ?? [];
    const q = search.trim().toLowerCase();
    const matched = q ? all.filter((h) => h.proxy_host_name?.toLowerCase().includes(q)) : all;
    // Hosts with a policy to manage first; the order within each group is the API's.
    return [...matched.filter((h) => h.waf_enabled), ...matched.filter((h) => !h.waf_enabled)];
  }, [hostsQuery.data, search]);

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title={t('navigation:sidebar.items.wafRules')}
        description={t('global.subtitle')}
        actions={<Link to="/waf/tester" className={buttonClasses()}>{t('navigation:sidebar.items.tester')}</Link>}
      />
      <RuleOverview />

      <Section
        title={t('overview.all')}
        description={t('overview.allHint')}
        action={<Button size="sm" aria-expanded={browsing} onClick={() => setBrowsing(!browsing)}>{t(browsing ? 'overview.hide' : 'overview.show')}</Button>}
      />
      {browsing && (<>
      <div className="flex flex-wrap items-center gap-2">
        <SegmentedControl<Scope>
          aria-label={t('navigation:sidebar.items.wafRules')}
          value={mainTab}
          onChange={setMainTab}
          options={[
            { value: 'global', label: t('global.tabs.global') },
            { value: 'hosts', label: t('global.tabs.perHost') },
          ]}
        />
        <HelpTip contentKey="help.global.description" ns="waf" />
      </div>

      {mainTab === 'global' ? (
        <GlobalWAFSettings />
      ) : hostsQuery.isLoading ? (
        <Card className="flex justify-center py-10">
          <Spinner size={20} />
        </Card>
      ) : hostsQuery.error ? (
        <ErrorBanner title={t('hostList.loadError')} onRetry={() => hostsQuery.refetch()} />
      ) : (hostsQuery.data?.hosts ?? []).length === 0 ? (
        <Card>
          <EmptyState icon={<IconShield size={22} />} title={t('hostList.noHosts')} />
        </Card>
      ) : (
        <div className="flex flex-col gap-3">
          {(hostsQuery.data?.hosts.length ?? 0) > 8 && (
            <SearchInput
              size="sm"
              className="w-full max-w-sm"
              aria-label={t('common:buttons.search')}
              placeholder={t('common:buttons.search')}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onClear={() => setSearch('')}
              clearLabel={t('common:buttons.clear')}
            />
          )}
          {hostsQuery.data?.hosts.some((h) => !h.waf_enabled) && (
            <Notice tone="info">{t('hostList.inactiveHint')}</Notice>
          )}
          <List as="ul" aria-label={t('global.tabs.perHost')}>
            {hosts.map((host) => (
              <WAFHostRow key={host.proxy_host_id} host={host} onManage={() => setSelectedHost(host)} />
            ))}
            {hosts.length === 0 && (
              <li className="px-3.5 py-6 text-center text-sm text-fg-subtle">{t('policyManager.noResults')}</li>
            )}
          </List>
        </div>
      )}

      </>)}

      {selectedHost && <WAFRulesModal host={selectedHost} onClose={() => setSelectedHost(null)} />}
    </div>
  );
}

function WAFHostRow({ host, onManage }: { host: WAFHostConfig; onManage: () => void }) {
  const { t } = useTranslation('waf');
  const name = (host.proxy_host_name !== 'Unnamed Host' && host.proxy_host_name) || t('policyManager.unnamedHost');
  const disabledReason = t('hostList.inactiveHint');

  const status = !host.waf_enabled ? (
    <Badge>{t('hostList.status.inactive')}</Badge>
  ) : host.waf_mode === 'blocking' ? (
    <Badge tone="success" dot>{t('hostList.status.blocking')}</Badge>
  ) : (
    <Badge tone="warning" dot>{t('hostList.status.detection')}</Badge>
  );

  return (
    <ListRow as="li" interactive={false} className="flex-wrap justify-between gap-y-2 sm:flex-nowrap">
      <div className="min-w-0 flex-1">
        <p className="truncate font-semibold text-fg" title={name}>{name}</p>
        {host.waf_enabled && (
          <p className="mt-0.5 text-caption text-fg-subtle">
            {host.exclusion_count > 0
              ? t('hostList.exclusionCount', { count: host.exclusion_count })
              : t('hostList.allRulesEnabled')}
          </p>
        )}
      </div>
      <div className="flex shrink-0 items-center gap-3">
        {status}
        <Button
          size="sm"
          onClick={onManage}
          disabled={!host.waf_enabled}
          title={host.waf_enabled ? undefined : disabledReason}
          aria-label={`${t('hostList.managePolicy')}: ${name}`}
        >
          {t('hostList.managePolicy')}
        </Button>
      </div>
    </ListRow>
  );
}
