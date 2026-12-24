import { useId, useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { useSearchParams } from 'react-router-dom';
import { unbanIP } from '../api/banned-ips';
import { fetchBlockCheck, type BlockCheck, type BlockCheckResult, type BlockRecord } from '../api/block-check';
import { usePermissions } from '../hooks/usePermissions';
import type { Log } from '../types/log';
import { useCountryName } from '../utils/countryName';
import { DATE, HOUR_MINUTE, formatDateTime } from '../utils/dateTime';
import { addressFromSupportCode } from '../utils/supportCode';
import { OfferedLink } from './common/OfferedLink';
import { LogDetailModal } from './log-viewer';
import { ALL_PROXY_HOSTS_KEY, fetchAllProxyHosts } from './waf-settings/allProxyHosts';
import {
  Badge,
  Button,
  EmptyState,
  ErrorBanner,
  Field,
  IconCheckCircle,
  Input,
  List,
  ListRow,
  Notice,
  PageHeader,
  Section,
  Spinner,
  useConfirm,
} from './ui';

/** Names of the reasons, as the access log shows them. */
const REASON_KEYS: Record<string, string> = {
  waf: 'waf',
  bot_filter: 'botFilter',
  rate_limit: 'rateLimit',
  geo_block: 'geoBlock',
  banned_ip: 'bannedIp',
  exploit_block: 'exploitBlock',
  uri_block: 'uriBlock',
  cloud_provider_challenge: 'cloudChallenge',
  cloud_provider_block: 'cloudBlock',
  access_denied: 'accessDenied',
  filter_subscription: 'filterSubscription',
  filter_subscription_ua: 'filterSubscription',
  unrecorded: 'unrecorded',
};

/** Blocked for what was asked, so the same request is blocked again from any address. */
const BY_REQUEST = new Set(['waf', 'unrecorded', 'filter_subscription_ua', 'bot_filter', 'exploit_block', 'uri_block', 'rate_limit']);

/** Where the setting behind a reason is changed. */
function settingPath(kind: string, host: string, hostId?: string): string | null {
  const onHost = (tab?: string) =>
    hostId ? `/proxy-hosts/${hostId}${tab ? `?tab=${tab}` : ''}` : `/proxy-hosts?q=${encodeURIComponent(host)}`;
  switch (kind) {
    case 'filter_subscription':
      return '/settings/filter-subscriptions';
    case 'access_denied':
      return '/access/lists';
    case 'login':
    case 'geo_block':
    case 'cloud_provider_block':
    case 'cloud_provider_challenge':
      return onHost('security');
    case 'maintenance':
      return onHost('advanced');
    case 'host_disabled':
      return onHost();
    default:
      return null;
  }
}

function logPath(record: BlockRecord, host: string, ip: string): string {
  const params = new URLSearchParams({ host, client_ip: ip });
  if (record.kind === 'waf') return `/logs/waf-events?${params}`;
  if (record.kind !== 'unrecorded') params.set('block_reason', record.kind.replace(/_ua$/, ''));
  return `/logs/access?${params}`;
}

/**
 * "Why is this visitor blocked?": a domain and an address in, the settings
 * that stop it and what was blocked lately out, each with the way to undo it.
 * The question lives in the URL, so other pages can link to an answer.
 */
export function BlockCheckPage() {
  const { t } = useTranslation(['waf', 'common']);
  const listId = useId();
  const [params, setParams] = useSearchParams();
  const host = params.get('host') ?? '';
  const ip = params.get('ip') ?? '';
  const [hostInput, setHostInput] = useState(host);
  const [ipInput, setIpInput] = useState(ip);

  // A link to another question arrives while the page is open.
  const [shown, setShown] = useState(`${host} ${ip}`);
  if (shown !== `${host} ${ip}`) {
    setShown(`${host} ${ip}`);
    setHostInput(host);
    setIpInput(ip);
  }

  const { data: hosts } = useQuery({ queryKey: ALL_PROXY_HOSTS_KEY, queryFn: fetchAllProxyHosts, staleTime: 60_000 });
  const { data, error, isFetching, refetch } = useQuery({
    queryKey: ['block-check', host, ip],
    queryFn: () => fetchBlockCheck(host, ip),
    enabled: host !== '' || ip !== '',
    staleTime: 0,
    retry: false,
  });

  const ask = (nextHost: string, nextIp: string) => {
    // A pasted address of a page is as good as its domain.
    const domain = nextHost.trim().replace(/^[a-z]+:\/\//i, '').replace(/[/?#].*$/, '').replace(/:\d+$/, '').toLowerCase();
    if (!domain && !nextIp.trim()) return;
    // The code of the block page stands for the visitor's address.
    nextIp = addressFromSupportCode(nextIp) ?? nextIp;
    if (domain === host && nextIp.trim() === ip) void refetch();
    else setParams({ ...(domain ? { host: domain } : {}), ...(nextIp.trim() ? { ip: nextIp.trim() } : {}) });
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    ask(hostInput, ipInput);
  };

  return (
    <div className="flex flex-col gap-4">
      <PageHeader title={t('blockCheck.title')} description={t('blockCheck.description')} />

      <Section>
        <form onSubmit={submit} className="grid items-start gap-3 sm:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)_auto]">
          <Field label={t('blockCheck.host')}>
            <Input
              name="host"
              list={listId}
              value={hostInput}
              onChange={(e) => setHostInput(e.target.value)}
              placeholder="app.example.com"
              autoComplete="off"
            />
          </Field>
          <Field label={t('blockCheck.ip')} hint={t('blockCheck.ipHint')}>
            <Input
              name="ip"
              value={ipInput}
              onChange={(e) => setIpInput(e.target.value)}
              placeholder="203.0.113.10"
              autoComplete="off"
              className="font-mono"
            />
          </Field>
          <Button type="submit" variant="primary" loading={isFetching} className="sm:mt-[26px]">
            {t('blockCheck.submit')}
          </Button>
        </form>
        <datalist id={listId}>
          {hosts?.flatMap((h) => h.domain_names).filter((d) => !d.startsWith('*')).map((d) => <option key={d} value={d} />)}
        </datalist>
      </Section>

      {error && <ErrorBanner title={t('blockCheck.failed')} detail={error.message} onRetry={() => void refetch()} />}
      {!data && isFetching && (
        <div className="flex justify-center py-10">
          <Spinner size={24} label={t('blockCheck.title')} />
        </div>
      )}
      {data && !error && (data.host && data.ip ? (
        <Answer data={data} ip={data.ip} />
      ) : (
        <Choices data={data} onPick={(picked) => (data.host ? ask(data.host, picked) : ask(picked, data.ip ?? ''))} />
      ))}
    </div>
  );
}

/** With half of the question, what the other half can be: the addresses blocked at the host, or the domains the address was blocked at. */
function Choices({ data, onPick }: { data: BlockCheckResult; onPick: (value: string) => void }) {
  const { t, i18n } = useTranslation('waf');
  const what = data.host ? 'clients' : 'hosts';
  const rows = data.host
    ? data.clients.map((c) => ({ ...c, value: c.ip }))
    : data.hosts.map((h) => ({ ...h, value: h.host }));
  if (data.logs_hidden) return <Notice>{t(`blockCheck.${what}.hidden`)}</Notice>;
  if (rows.length === 0) {
    return (
      <Section>
        <EmptyState
          icon={<IconCheckCircle />}
          title={t(`blockCheck.${what}.none`, { hours: data.window_hours })}
          description={data.host && !data.host_found ? t('blockCheck.hostUnknown', { host: data.host }) : undefined}
        />
      </Section>
    );
  }
  return (
    <Section title={t(`blockCheck.${what}.title`, { hours: data.window_hours })} description={t(`blockCheck.${what}.hint`)}>
      <List className="-mx-2 bg-transparent p-0">
        {rows.map((row) => (
          <ListRow key={row.value} as="li" interactive={false} className="flex-wrap justify-between gap-y-2">
            <span className="min-w-0">
              <span className="font-mono font-medium break-all text-fg">{row.value}</span>
              <span className="block text-caption text-fg-subtle">
                {t('blockCheck.times', { count: row.count })} · {t('blockCheck.last', { time: formatDateTime(row.last_seen, { ...DATE, ...HOUR_MINUTE }, i18n.language) })}
              </span>
            </span>
            <Button size="sm" onClick={() => onPick(row.value)} aria-label={`${t('blockCheck.pick')}: ${row.value}`}>
              {t('blockCheck.pick')}
            </Button>
          </ListRow>
        ))}
      </List>
    </Section>
  );
}

/** The WAF event of a record as the log detail takes it; the detail loads the rest. */
const eventRow = (r: BlockRecord, host: string, ip: string): Log => ({
  id: r.log_id,
  created_at: r.log_created_at,
  timestamp: r.last_seen,
  log_type: 'modsec',
  host,
  client_ip: ip,
  request_uri: r.last_uri,
  rule_id: r.rule_id,
  rule_message: r.rule_message,
});

function Answer({ data, ip }: { data: BlockCheckResult; ip: string }) {
  const { t, i18n } = useTranslation(['waf', 'logs', 'common']);
  const countryName = useCountryName();
  const country = data.country_code ? countryName(data.country_code, data.country ?? data.country_code) : '';
  const verdict = data.checks.some((c) => c.verdict === 'blocks')
    ? 'blocks'
    : data.checks.some((c) => c.verdict === 'challenges')
      ? 'challenges'
      : data.checks.length > 0
        ? 'login'
        : 'passes';
  // The WAF's own events say more than the bare 403 lines of the same requests.
  const { can } = usePermissions();
  const queryClient = useQueryClient();
  const [excepting, setExcepting] = useState<BlockRecord | null>(null);
  const hasWAF = data.recent.some((r) => r.kind === 'waf');
  const recent = data.recent.filter((r) => !(hasWAF && r.kind === 'unrecorded'));
  // No setting stops the address, but what it asked for was blocked, or a block was undone since.
  const outcome = verdict !== 'passes' || recent.length === 0 ? verdict : recent.some((r) => BY_REQUEST.has(r.kind) && !r.excepted) ? 'request' : 'undone';
  const reason = (kind: string) => (REASON_KEYS[kind] ? t(`logs:reasons.${REASON_KEYS[kind]}`) : t(`blockCheck.kinds.${kind}`, { defaultValue: kind }));

  return (
    <>
      {!data.host_found ? (
        <Notice tone="warning">{t('blockCheck.hostUnknown', { host: data.host })}</Notice>
      ) : (
        <Notice tone={outcome === 'blocks' ? 'danger' : outcome === 'passes' || outcome === 'undone' ? 'success' : 'warning'} role="status">
          <p className="font-semibold">{t(`blockCheck.verdict.${outcome}`)}</p>
          <p className="mt-0.5 text-caption">
            {data.trusted && `${t('blockCheck.trusted')} `}
            {(!data.trusted || outcome === 'request' || outcome === 'login') && t(outcome === 'passes' && data.logs_hidden ? 'blockCheck.logsHidden' : `blockCheck.verdictHint.${outcome}`)}
            {data.domain_entries && ` ${t('blockCheck.domainEntries')}`}
          </p>
        </Notice>
      )}

      {data.checks.length > 0 && (
        <Section title={t('blockCheck.nowTitle')} description={country ? t('blockCheck.subject', { ip, country }) : ip}>
          <ul className="flex flex-col divide-y divide-subtle">
            {data.checks.map((c, i) => (
              <CheckRow key={c.ban_id ?? `${c.kind}-${i}`} check={c} host={data.host} hostId={data.host_id} ip={ip} label={reason(c.kind)} country={country} />
            ))}
          </ul>
        </Section>
      )}

      {!data.logs_hidden && <Section title={t('blockCheck.recentTitle', { hours: data.window_hours })} description={recent.length > 0 ? t('blockCheck.recentHint') : undefined}>
        {recent.length === 0 ? (
          <p className="text-sm text-fg-muted">{t('blockCheck.noRecent')}</p>
        ) : (
          <ul className="flex flex-col divide-y divide-subtle">
            {recent.map((r) => (
              <li key={`${r.kind}-${r.rule_id ?? 0}-${r.target ?? ''}`} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 py-3 first:pt-0 last:pb-0">
                <div className="min-w-0 flex-1 basis-64">
                  <p className="flex flex-wrap items-center gap-2 font-medium text-fg">
                    <Badge tone="danger">{reason(r.kind)}</Badge>
                    {r.rule_id ? <span className="font-mono text-caption text-fg-muted">{r.rule_id}</span> : null}
                    <span className="tabular-nums">{t('blockCheck.times', { count: r.count })}</span>
                    {r.excepted && <Badge tone="success">{t('blockCheck.excepted')}</Badge>}
                  </p>
                  {r.kind === 'filter_subscription_ua' ? (
                    <p className="mt-1 text-sm break-words text-fg-muted">{t('blockCheck.detail.userAgent', { name: r.rule_message, entry: r.target })}</p>
                  ) : (
                    r.rule_message && <p className="mt-1 text-sm text-fg-muted">{r.rule_message}</p>
                  )}
                  <p className="mt-1 text-caption text-fg-subtle">
                    {t('blockCheck.last', { time: formatDateTime(r.last_seen, { ...DATE, ...HOUR_MINUTE }, i18n.language) })}
                    {r.last_uri && <span className="font-mono break-all"> · {r.last_uri}</span>}
                    {r.target?.startsWith('ARGS:') && ` · ${t('blockCheck.argument', { name: r.target.slice(5) })}`}
                  </p>
                </div>
                <span className="flex items-center gap-3">
                  <OfferedLink to={logPath(r, data.host, ip)} className="text-sm">
                    {t('blockCheck.openLog')}
                  </OfferedLink>
                  {r.kind === 'waf' && !r.excepted && (
                    <Button size="sm" onClick={() => setExcepting(r)} disabled={!can('waf:write')} title={can('waf:write') ? undefined : t('common:noPermission')}>
                      {t('blockCheck.except')}
                    </Button>
                  )}
                </span>
              </li>
            ))}
          </ul>
        )}
      </Section>}

      {excepting && (
        <LogDetailModal
          log={eventRow(excepting, data.host, ip)}
          startWithException
          onClose={() => {
            setExcepting(null);
            void queryClient.invalidateQueries({ queryKey: ['block-check'] });
          }}
        />
      )}
    </>
  );
}

function CheckRow({ check, host, hostId, ip, label, country }: { check: BlockCheck; host: string; hostId?: string; ip: string; label: string; country: string }) {
  const { t, i18n } = useTranslation(['waf', 'common']);
  const { can } = usePermissions();
  const confirm = useConfirm();
  const queryClient = useQueryClient();
  const unban = useMutation({
    mutationFn: unbanIP,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['block-check'] });
      void queryClient.invalidateQueries({ queryKey: ['banned-ips'] });
    },
  });

  const detail = (() => {
    switch (check.kind) {
      case 'banned_ip': {
        const until = check.expires_at
          ? t('blockCheck.detail.until', { time: formatDateTime(check.expires_at, { ...DATE, ...HOUR_MINUTE }, i18n.language) })
          : t('blockCheck.detail.permanent');
        return [check.ban_global ? t('blockCheck.detail.banGlobal') : t('blockCheck.detail.banHost'), until, check.reason].filter(Boolean).join(' · ');
      }
      case 'filter_subscription':
        return t('blockCheck.detail.subscription', { name: check.source_name, entry: check.matched });
      case 'geo_block':
        if (check.matched === '--') return t('blockCheck.detail.geoUnknown');
        return t(check.mode === 'whitelist' ? 'blockCheck.detail.geoNotAllowed' : 'blockCheck.detail.geoBlocked', { country: country || check.matched });
      case 'cloud_provider_block':
      case 'cloud_provider_challenge':
        return t('blockCheck.detail.cloud', { range: check.matched });
      case 'login':
        return check.source_name ? t('blockCheck.detail.provider', { name: check.source_name }) : t('blockCheck.detail.ownLogin');
      case 'access_denied':
        if (!check.source_name) return t(check.verdict === 'login' ? 'blockCheck.detail.loginHidden' : 'blockCheck.detail.listHidden');
        if (check.verdict === 'login') return t('blockCheck.detail.login', { name: check.source_name });
        return check.matched
          ? t('blockCheck.detail.listRule', { name: check.source_name, rule: check.matched })
          : t('blockCheck.detail.listMissing', { name: check.source_name });
      default:
        return t(`blockCheck.detail.${check.kind}`, { defaultValue: '' });
    }
  })();

  const path = settingPath(check.kind, host, hostId);
  const banID = check.ban_id;
  return (
    <li className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 py-3 first:pt-0 last:pb-0">
      <div className="min-w-0 flex-1 basis-64">
        <p className="flex flex-wrap items-center gap-2">
          <Badge tone={check.verdict === 'blocks' ? 'danger' : 'warning'}>{label}</Badge>
          {check.verdict !== 'blocks' && <span className="text-caption text-fg-muted">{t(`blockCheck.effect.${check.verdict}`)}</span>}
        </p>
        <p className="mt-1 text-sm break-words text-fg-muted">{detail}</p>
        {unban.error && <p role="alert" className="mt-1 text-caption text-danger">{unban.error.message}</p>}
      </div>
      {banID ? (
        <Button
          size="sm"
          loading={unban.isPending}
          disabled={!can('waf:write')}
          title={can('waf:write') ? undefined : t('common:noPermission')}
          onClick={async () => {
            if (await confirm({ title: t('bannedIp.confirm.unban', { ip }), confirmLabel: t('bannedIp.actions.unban') })) unban.mutate(banID);
          }}
        >
          {t('bannedIp.actions.unban')}
        </Button>
      ) : (
        path && <OfferedLink to={path} className="text-sm">{t('blockCheck.openSetting')}</OfferedLink>
      )}
    </li>
  );
}
