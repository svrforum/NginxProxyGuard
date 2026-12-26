import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import type { TFunction } from 'i18next';
import type { ProxyHost } from '../../types/proxy-host';
import type { TabType } from '../proxy-host/types';
import { formatHostPort } from '../common/hostPort';
import { protectionText } from '../protection/protectionText';
import { Badge, IconExternalLink, IconLock, IconRefresh, IconShield, cx } from '../ui';

// The cells of a host row. ProxyHostRow lays them out; each one owns its own
// small state (domain and tag "+N" toggles) so a toggle re-renders one cell.

export type HealthDot = 'checking' | 'online' | 'offline' | 'unknown';

// Cap the per-row domain list so a multi-domain host (wildcard/SAN cert can
// front a dozen+ subdomains) doesn't tower the row. The rest stay one click
// away behind "+N more".
const MAX_VISIBLE_DOMAINS = 3;

// Same reason as the domain cap: a host may carry up to ten tags. Three chips
// plus a +N toggle whose tooltip spells the rest out.
const MAX_VISIBLE_TAGS = 3;

function isStreamHost(host: ProxyHost) {
  return host.proxy_type === 'stream';
}

function streamSource(host: ProxyHost) {
  const protocol = (host.stream_protocol || 'tcp').toUpperCase();
  const listenHost = host.stream_listen_host?.trim() || '*';
  const listenPort = host.stream_listen_port || '?';
  return `${protocol} ${listenHost}:${listenPort}`;
}

function destination(host: ProxyHost) {
  return isStreamHost(host)
    ? `${host.stream_protocol || 'tcp'}://${formatHostPort(host.forward_host, host.forward_port)}`
    : `${host.forward_scheme}://${formatHostPort(host.forward_host, host.forward_port)}`;
}

/** Visitors can open it over HTTPS: a certificate that is still to come does not count. */
function hasHTTPS(host: ProxyHost) {
  return host.ssl_enabled && (!host.https || host.https.state === 'active');
}

const moreToggle = 'self-start rounded-badge text-caption font-medium text-accent hover:underline';

/** Domains (links that open the site) or, for a stream host, the listener. */
export function HostNames({ host }: { host: ProxyHost }) {
  const { t } = useTranslation('proxyHost');
  const [expanded, setExpanded] = useState(false);
  const all = host.domain_names ?? [];
  const visible = expanded ? all : all.slice(0, MAX_VISIBLE_DOMAINS);
  const off = !host.enabled;
  const secure = hasHTTPS(host);

  const toggle = all.length > MAX_VISIBLE_DOMAINS && (
    <button type="button" onClick={() => setExpanded((v) => !v)} aria-expanded={expanded} className={moreToggle}>
      {expanded ? t('list.domainsCollapse') : t('list.domainsMore', { count: all.length - visible.length })}
    </button>
  );

  if (isStreamHost(host)) {
    const source = streamSource(host);
    return (
      <div className="flex min-w-0 flex-col gap-1">
        <span title={source} className={cx('truncate text-base leading-[1.35] font-semibold', off ? 'text-fg-subtle' : 'text-fg')}>
          {source}
        </span>
        {visible.length > 0 && (
          <div className="flex min-w-0 flex-wrap gap-1">
            {visible.map((domain, i) => (
              <Badge key={`${i}-${domain}`} title={domain}>
                <span className="truncate">{domain}</span>
              </Badge>
            ))}
          </div>
        )}
        {toggle}
      </div>
    );
  }

  return (
    <div className="flex min-w-0 flex-col gap-0.5">
      {visible.map((domain, i) => (
        <a
          key={`${i}-${domain}`}
          href={`${secure ? 'https' : 'http'}://${domain}`}
          target="_blank"
          rel="noopener noreferrer"
          title={domain}
          className={cx(
            'group/link flex min-w-0 max-w-fit items-center gap-1.5 rounded-badge hover:text-accent hover:underline',
            i === 0 ? 'text-base leading-[1.35] font-semibold' : 'text-sm font-medium',
            off ? 'text-fg-subtle' : i === 0 ? 'text-fg' : 'text-fg-muted',
          )}
        >
          {i === 0 && secure && (
            <IconLock size={15} strokeWidth={2.2} className={off ? 'text-fg-subtle' : 'text-success'} />
          )}
          <span className="min-w-0 truncate">{domain}</span>
          <IconExternalLink size={13} className="text-fg-subtle group-hover/link:text-accent" />
        </a>
      ))}
      {toggle}
    </div>
  );
}

// The dot's colour is backed by a name for screen readers, and an unreachable
// backend also says so in words, so the state never rests on colour alone.
function HealthIndicator({ status }: { status: HealthDot }) {
  const { t } = useTranslation('proxyHost');
  const dot = 'size-2 shrink-0 rounded-full bg-current';
  if (status === 'offline') {
    return (
      <span data-health={status} className="inline-flex items-center gap-1.5 text-caption font-medium whitespace-nowrap text-danger">
        <span aria-hidden="true" className={dot} />
        {t('list.health.offline')}
      </span>
    );
  }
  const label = t(`list.health.${status}`);
  const tone = status === 'online' ? 'text-success' : status === 'checking' ? 'text-accent motion-safe:animate-pulse' : 'text-fg-disabled';
  return <span data-health={status} role="img" aria-label={label} title={label} className={cx(dot, tone)} />;
}

function RowTags({ tags, onTagClick }: { tags: string[]; onTagClick: (tag: string) => void }) {
  const { t } = useTranslation('proxyHost');
  const [expanded, setExpanded] = useState(false);
  if (tags.length === 0) return null;
  const hidden = tags.slice(MAX_VISIBLE_TAGS);
  return (
    <span className="inline-flex min-w-0 flex-wrap items-center gap-1" data-testid="row-tags">
      {(expanded ? tags : tags.slice(0, MAX_VISIBLE_TAGS)).map((tag) => (
        <button
          key={tag}
          type="button"
          onClick={() => onTagClick(tag)}
          title={t('list.tags.filterBy', { tag })}
          className="inline-flex h-[22px] max-w-48 items-center rounded-badge bg-chip px-2 text-micro text-fg-muted transition-[background-color,color] duration-150 ease-out hover:bg-control-hover hover:text-fg"
        >
          <span className="truncate">{tag}</span>
        </button>
      ))}
      {hidden.length > 0 && (
        <button
          type="button"
          onClick={() => setExpanded((v) => !v)}
          aria-expanded={expanded}
          title={expanded ? undefined : hidden.join(', ')}
          className="rounded-badge px-1 text-caption font-medium text-fg-subtle hover:text-fg hover:underline"
        >
          {expanded ? t('list.domainsCollapse') : t('list.tags.more', { count: hidden.length })}
        </button>
      )}
    </span>
  );
}

interface DestinationProps {
  host: ProxyHost;
  health: HealthDot;
  onCheckHealth: (hostId: string) => void;
  onTagClick: (tag: string) => void;
}

/** Second line: backend health, where traffic goes, a re-check button, then the tags. */
export function Destination({ host, health, onCheckHealth, onTagClick }: DestinationProps) {
  const { t } = useTranslation('proxyHost');
  const dest = destination(host);
  return (
    <div className="mt-1 flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 text-sm text-fg-subtle">
      <HealthIndicator status={health} />
      <span className="flex min-w-0 items-center gap-0.5">
        <code title={dest} className="min-w-0 truncate font-mono text-[0.8125rem]">
          {dest}
        </code>
        <button
          type="button"
          onClick={() => onCheckHealth(host.id)}
          aria-label={t('list.refreshStatus')}
          title={t('list.refreshStatus')}
          className={cx(
            'relative grid size-6 shrink-0 place-items-center rounded-control-sm text-fg-subtle transition-[background-color,color] duration-150 ease-out hover:bg-hover hover:text-fg',
            // A finger gets 40x40 without the 24px button growing.
            'pointer-coarse:before:absolute pointer-coarse:before:-inset-2',
          )}
        >
          <IconRefresh size={14} />
        </button>
      </span>
      <RowTags tags={host.tags ?? []} onTagClick={onTagClick} />
    </div>
  );
}

interface Feature {
  /** Not the label: until the texts are loaded every label is the same empty one. */
  key: string;
  label: string;
  tab: TabType;
  title: string;
  /** With the shield: the level of protection, whose name alone says little. */
  icon?: boolean;
}

function features(host: ProxyHost, t: TFunction<readonly ['proxyHost', 'protection']>, accessListName?: string): Feature[] {
  const hint = t('list.editFeatureHint');
  if (isStreamHost(host)) {
    const list: Feature[] = [
      { key: 'protocol', label: (host.stream_protocol || 'tcp').toUpperCase(), tab: 'basic', title: t('list.editStreamProtocol') },
    ];
    if (host.stream_ssl_preread) list.push({ key: 'sni', label: 'SNI', tab: 'basic', title: hint });
    if (host.stream_accept_proxy_protocol || host.stream_send_proxy_protocol) list.push({ key: 'proxy', label: 'PROXY', tab: 'basic', title: hint });
    return list;
  }
  const list: Feature[] = [];
  // What nginx runs, not what the columns of the host say: one that follows
  // the default for all hosts runs that (#369).
  if (host.protection) {
    const label = protectionText(t, host.protection);
    list.push({ key: 'protection', label, tab: 'security', title: t('list.editProtection', { value: label }), icon: true });
  }
  if (hasHTTPS(host)) {
    list.push({ key: 'https', label: `HTTPS${host.ssl_http2 ? '+H2' : ''}${host.ssl_http3 ? '+H3' : ''}`, tab: 'ssl', title: hint });
  }
  if (host.allow_websocket_upgrade) list.push({ key: 'websocket', label: 'WebSocket', tab: 'performance', title: hint });
  if (host.cache_enabled) list.push({ key: 'cache', label: t('form.performance.cache.enabled'), tab: 'performance', title: hint });
  if (host.access_list_id) {
    list.push({
      key: 'access-list',
      label: t('form.security.accessList'),
      tab: 'security',
      title: accessListName ? t('list.editAccessList', { name: accessListName }) : hint,
    });
  }
  return list;
}

// One hue per tab of the form in the colourful theme (themes.css); grey otherwise.
const tabHue: Partial<Record<TabType, number>> = { basic: 1, upstream: 2, ssl: 3, security: 4, protection: 5, performance: 6, advanced: 1 };

/** Enabled features as grey badges; each opens the form on the tab that sets it. Null when there are none. */
export function FeatureBadges({
  host,
  accessListName,
  onEdit,
  className,
}: {
  host: ProxyHost;
  accessListName?: string;
  onEdit: (host: ProxyHost, tab?: TabType) => void;
  className?: string;
}) {
  const { t } = useTranslation(['proxyHost', 'protection']);
  const list = features(host, t, accessListName);
  if (list.length === 0) return null;
  return (
    <div className={cx('flex min-w-0 flex-wrap gap-1.5', className)}>
      {list.map((f) => (
        <button
          key={f.key}
          type="button"
          onClick={() => onEdit(host, f.tab)}
          title={f.title}
          data-hue={tabHue[f.tab]}
          className="hue-badge inline-flex h-[22px] items-center rounded-badge bg-chip px-2 text-micro whitespace-nowrap text-fg-muted transition-[background-color,color] duration-150 ease-out hover:bg-control-hover hover:text-fg"
        >
          {f.icon && <IconShield size={12} className="me-1" />}
          {f.label}
        </button>
      ))}
    </div>
  );
}

/** Text label with a dot; a config error is a button that opens the form. Maintenance is a second badge. */
export function HostState({ host, onEdit, className }: { host: ProxyHost; onEdit: (host: ProxyHost, tab?: TabType) => void; className?: string }) {
  const { t } = useTranslation('proxyHost');
  return (
    <div className={cx('flex flex-wrap items-center gap-x-2 gap-y-1', className)}>
      {host.config_status === 'error' ? (
        <button
          type="button"
          onClick={() => onEdit(host)}
          title={host.config_error ? t('list.status.errorTooltip', { error: host.config_error }) : t('list.status.error')}
          className="inline-flex h-[22px] items-center gap-[5px] rounded-badge bg-danger-subtle px-2 text-micro text-danger hover:underline"
        >
          <span aria-hidden="true" className="size-1.5 rounded-full bg-current motion-safe:animate-pulse" />
          {t('list.status.error')}
        </button>
      ) : (
        <span
          className={cx(
            'inline-flex items-center gap-1.5 text-[0.8125rem] leading-none font-semibold whitespace-nowrap',
            host.enabled ? 'text-success' : 'text-fg-subtle',
          )}
        >
          <span aria-hidden="true" className="size-1.5 rounded-full bg-current" />
          {host.enabled ? t('list.status.active') : t('list.status.disabled')}
        </span>
      )}
      {(host.https?.state === 'waiting' || host.https?.state === 'failed') && (
        <button
          type="button"
          onClick={() => onEdit(host, 'ssl')}
          title={t(`https.${host.https.state}`)}
          data-https={host.https.state}
          className={cx(
            'inline-flex h-[22px] items-center gap-[5px] rounded-badge px-2 text-micro whitespace-nowrap hover:underline',
            host.https.state === 'failed' ? 'bg-danger-subtle text-danger' : 'bg-chip text-fg-muted',
          )}
        >
          {t(`https.badge.${host.https.state}`)}
        </button>
      )}
      {host.maintenance_enabled && <Badge tone="warning">{t('list.status.maintenance')}</Badge>}
    </div>
  );
}
