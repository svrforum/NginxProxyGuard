import { useEffect, useId, useRef, type ReactNode } from 'react';
import { useTranslation, Trans } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import { ContributingRules } from './ContributingRules';
import { RequestURIBlock } from './RequestURIBlock';
import type { Log } from '../../../types/log';
import type { URIMatchType } from '../../../types/security';
import { formatBytes, isUnrecordedBlock } from '../utils';
import { fetchExploitRules } from '../../../api/exploit-rules';
import { fetchWAFEventRules } from '../../../api/waf';
import { matchedArgument } from './matchedArgument';
import { usePermissions } from '../../../hooks/usePermissions';
import { StatusCodeBadge, MethodBadge, BlockReasonBadge } from '../badges';
import { Badge, Button, Field, IconInfo, Input, Notice, Section, SegmentedControl, Select } from '../../ui';
import { OfferedLink } from '../../common/OfferedLink';
import { ActionWell, DetailGrid, DetailItem } from './DetailParts';

// IP Ban Form
interface BanIPFormProps {
  log: Log;
  banReason: string;
  setBanReason: (v: string) => void;
  banDuration: number | undefined;
  setBanDuration: (v: number | undefined) => void;
  isGlobalBan: boolean;
  setIsGlobalBan: (v: boolean) => void;
  onSubmit: () => void;
  onCancel: () => void;
  isPending: boolean;
}

export function BanIPForm({
  log, banReason, setBanReason, banDuration, setBanDuration, isGlobalBan, setIsGlobalBan, onSubmit, onCancel, isPending,
}: BanIPFormProps) {
  const { t } = useTranslation('logs');
  return (
    <ActionWell title={t('banIP.title', { ip: log.client_ip })}>
      <Field label={t('banIP.scope')} group hint={isGlobalBan ? t('banIP.globalDescription') : undefined}>
        <SegmentedControl
          block
          value={isGlobalBan ? 'global' : 'host'}
          onChange={(v) => setIsGlobalBan(v === 'global')}
          options={[
            { value: 'host', label: t('banIP.perHost') },
            { value: 'global', label: t('banIP.global') },
          ]}
        />
      </Field>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label={t('banIP.reason')}>
          <Input value={banReason} onChange={(e) => setBanReason(e.target.value)} placeholder={t('banIP.reasonPlaceholder')} />
        </Field>
        <Field label={t('banIP.duration')}>
          <Select
            value={banDuration ?? ''}
            onChange={(e) => setBanDuration(e.target.value ? parseInt(e.target.value) : undefined)}
          >
            <option value="">{t('banIP.permanent')}</option>
            <option value="3600">{t('banIP.duration1h')}</option>
            <option value="86400">{t('banIP.duration1d')}</option>
            <option value="604800">{t('banIP.duration1w')}</option>
            <option value="2592000">{t('banIP.duration1m')}</option>
          </Select>
        </Field>
      </div>
      <div className="flex justify-end gap-2">
        <Button onClick={onCancel}>{t('banIP.cancel')}</Button>
        <Button variant="dangerSolid" onClick={onSubmit} loading={isPending}>
          {isPending ? t('banIP.processing') : (isGlobalBan ? t('banIP.submitGlobal') : t('banIP.submit'))}
        </Button>
      </div>
    </ActionWell>
  );
}

// URI Block Form
interface BlockURIFormProps {
  log: Log;
  uriMatchType: URIMatchType;
  setURIMatchType: (t: URIMatchType) => void;
  uriDescription: string;
  setURIDescription: (d: string) => void;
  proxyHostId: string | null;
  onSubmit: () => void;
  onCancel: () => void;
  isPending: boolean;
}

export function BlockURIForm({
  log, uriMatchType, setURIMatchType, uriDescription, setURIDescription, proxyHostId, onSubmit, onCancel, isPending,
}: BlockURIFormProps) {
  const { t } = useTranslation('logs');
  return (
    <ActionWell title={t('blockURI.title')}>
      {!proxyHostId && log.host && <p className="text-caption text-fg-muted">{t('blockURI.loadingHost')}</p>}
      <DetailItem label={t('blockURI.pattern')} mono>
        {log.request_uri}
      </DetailItem>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label={t('blockURI.matchType')}>
          <Select value={uriMatchType} onChange={(e) => setURIMatchType(e.target.value as URIMatchType)}>
            <option value="exact">{t('blockURI.matchTypes.exact')}</option>
            <option value="prefix">{t('blockURI.matchTypes.prefix')}</option>
            <option value="regex">{t('blockURI.matchTypes.regex')}</option>
          </Select>
        </Field>
        <Field label={t('blockURI.description')}>
          <Input
            value={uriDescription}
            onChange={(e) => setURIDescription(e.target.value)}
            placeholder={t('blockURI.descriptionPlaceholder')}
          />
        </Field>
      </div>
      <div className="flex justify-end gap-2">
        <Button onClick={onCancel}>{t('blockURI.cancel')}</Button>
        <Button variant="dangerSolid" onClick={onSubmit} loading={isPending} disabled={!proxyHostId}>
          {isPending ? t('blockURI.processing') : t('blockURI.submit')}
        </Button>
      </div>
    </ActionWell>
  );
}

// Disable Rule Form
interface DisableRuleFormProps {
  log: Log;
  disableReason: string;
  setDisableReason: (r: string) => void;
  isGlobalDisable: boolean;
  setIsGlobalDisable: (v: boolean) => void;
  /** How narrowly the rule is switched off. Per-host only — a global
   *  exclusion has no scope. (#231) */
  ruleScope: 'host' | 'uri' | 'param';
  setRuleScope: (v: 'host' | 'uri' | 'param') => void;
  scopeValue: string;
  setScopeValue: (v: string) => void;
  /** Rules picked from the event's full list; empty means "the row's rule". */
  selectedRules: number[];
  setSelectedRules: (ids: number[]) => void;
  onSubmit: () => void;
  onCancel: () => void;
  isPending: boolean;
}

export function DisableRuleForm({
  log, disableReason, setDisableReason, isGlobalDisable, setIsGlobalDisable,
  ruleScope, setRuleScope, scopeValue, setScopeValue, selectedRules, setSelectedRules,
  onSubmit, onCancel, isPending,
}: DisableRuleFormProps) {
  const { t } = useTranslation('logs');
  const scopeValueId = useId();
  // Shares ContributingRules' query. An event all of whose rules matched in
  // one argument opens on that argument: narrower than the path, which for a
  // form is often the whole site (/index.php).
  const { data: event } = useQuery({
    queryKey: ['waf-event-rules', log.id],
    queryFn: () => fetchWAFEventRules(log.id, log.created_at),
    enabled: !!log.id && !!log.created_at,
    staleTime: 10_000,
  });
  const argument = event ? matchedArgument(event.rules) : '';
  // Only a suggestion: a scope the operator chose before it arrived stays.
  const touched = useRef(false);
  useEffect(() => {
    if (!argument || touched.current) return;
    touched.current = true;
    setRuleScope('param');
    setScopeValue(argument);
  }, [argument, setRuleScope, setScopeValue]);
  return (
    <ActionWell title={t('disableRule.title', { ruleId: log.rule_id })}>
      <Field
        label={t('disableRule.scope', { defaultValue: '비활성화 범위' })}
        group
        hint={
          isGlobalDisable
            ? !log.host
              ? t('disableRule.noHostInfo', { defaultValue: '호스트 정보가 없는 로그입니다. 전역 비활성화만 가능합니다.' })
              : t('disableRule.globalDescription', { defaultValue: '이 정책은 모든 프록시 호스트에서 비활성화됩니다.' })
            : undefined
        }
      >
        <SegmentedControl
          block
          value={isGlobalDisable ? 'global' : 'host'}
          onChange={(v) => setIsGlobalDisable(v === 'global')}
          options={[
            { value: 'host', label: t('disableRule.perHost', { defaultValue: '이 호스트만' }), disabled: !log.host },
            { value: 'global', label: t('disableRule.global', { defaultValue: '전역 비활성화 (모든 호스트)' }) },
          ]}
        />
      </Field>

      {/* How narrowly to switch it off. Turning a rule off for a whole host
          reopens the attack it exists to stop on every other path, so the
          narrower options come first and are prefilled from this request. (#231) */}
      {!isGlobalDisable && (
        <Field label={t('disableRule.narrowTitle')} group hint={t(`disableRule.scopeHint.${ruleScope}`)}>
          <SegmentedControl
            block
            value={ruleScope}
            onChange={(mode) => {
              touched.current = true;
              setRuleScope(mode);
              setScopeValue(mode === 'uri' ? (log.request_uri?.split('?')[0] ?? '/') : mode === 'param' ? argument : '');
            }}
            options={(['host', 'uri', 'param'] as const).map((mode) => ({
              value: mode,
              label: <span data-testid={`disable-scope-${mode}`}>{t(`disableRule.scopes.${mode}`)}</span>,
            }))}
          />
        </Field>
      )}
      {!isGlobalDisable && ruleScope !== 'host' && (
        <Input
          id={scopeValueId}
          value={scopeValue}
          onChange={(e) => {
            touched.current = true;
            setScopeValue(e.target.value);
          }}
          data-testid="disable-scope-value"
          aria-label={t('disableRule.narrowTitle')}
          placeholder={t(`disableRule.scopePlaceholder.${ruleScope}`)}
          className="font-mono"
        />
      )}

      {!isGlobalDisable && (
        <ContributingRules
          log={log}
          scopeType={ruleScope}
          scopeValue={scopeValue}
          selected={selectedRules}
          setSelected={setSelectedRules}
        />
      )}

      <Field label={t('disableRule.reason')}>
        <Input
          value={disableReason}
          onChange={(e) => setDisableReason(e.target.value)}
          placeholder={t('disableRule.reasonPlaceholder')}
        />
      </Field>
      <p className="text-caption text-fg-muted">
        {isGlobalDisable
          ? <span>{t('disableRule.globalNote', { ruleId: log.rule_id, defaultValue: `정책 ${log.rule_id}이(가) 모든 호스트에서 비활성화됩니다.` })}</span>
          : (
            <span>
              <Trans
                ns="logs"
                i18nKey="disableRule.description"
                values={{
                  // Name what will actually be switched off: with several
                  // contributing rules picked, the row's single rule id was wrong.
                  ruleId: selectedRules.length > 1 ? selectedRules.join(', ') : (selectedRules[0] ?? log.rule_id),
                  host: log.host,
                }}
                components={{ 1: <strong className="text-fg" /> }}
              />
            </span>
          )
        }
      </p>
      <div className="flex justify-end gap-2">
        <Button onClick={onCancel}>{t('disableRule.cancel')}</Button>
        <Button variant="dangerSolid" onClick={onSubmit} loading={isPending}>
          {isPending
            ? t('disableRule.processing')
            : (isGlobalDisable
              ? t('disableRule.submitGlobal', { ruleId: log.rule_id, defaultValue: '전역 비활성화' })
              : selectedRules.length > 1
                ? t('disableRule.submitMany', { count: selectedRules.length })
                : t('disableRule.submit', { ruleId: selectedRules[0] ?? log.rule_id }))}
        </Button>
      </div>
    </ActionWell>
  );
}

// Highlights why the request was blocked. Surfaces specifics (rule id, exploit
// rule, bot category) so triaging false positives doesn't require digging
// through the raw log line.
const BOT_CATEGORY_KEY: Record<string, string> = {
  bad_bot: 'badBot',
  ai_bot: 'aiBot',
  suspicious: 'suspicious',
  search_engine: 'searchEngine',
};

function BlockReasonSummary({ log }: { log: Log }) {
  const { t } = useTranslation('logs');
  const { can, isLoading: permissionsLoading } = usePermissions();
  // The log stores the exploit rule's ID; its name lives in the rule list (#390).
  // Roles without waf:read keep seeing the ID alone.
  const { data: exploitRules } = useQuery({
    queryKey: ['exploit-rules'],
    queryFn: fetchExploitRules,
    staleTime: 5 * 60 * 1000,
    enabled: log.block_reason === 'exploit_block' && !permissionsLoading && can('waf:read'),
  });
  if (!log.block_reason || log.block_reason === 'none') return null;

  const ruleId = log.rule_id ? String(log.rule_id) : null;
  const exploitRule = log.block_reason === 'exploit_block' && log.exploit_rule && log.exploit_rule !== '-' ? log.exploit_rule : null;
  const exploitRuleName = exploitRules?.categories?.flatMap((c) => c.rules ?? []).find((r) => r.id === exploitRule)?.name;
  const hasDetails =
    (log.block_reason === 'waf' && ruleId) ||
    log.attack_type ||
    exploitRule ||
    (log.block_reason === 'bot_filter' && log.bot_category) ||
    (log.block_reason === 'uri_block' && log.request_uri);

  return (
    <Section
      level={4}
      title={t('detail.blockReason', { defaultValue: '차단 원인' })}
      action={<BlockReasonBadge reason={log.block_reason} category={log.bot_category} />}
    >
      {hasDetails && (
        <DetailGrid columns="sm:grid-cols-2">
          {log.block_reason === 'waf' && ruleId && (
            <DetailItem label={t('detail.ruleId')} mono copy={ruleId}>
              {ruleId}
            </DetailItem>
          )}
          {log.attack_type && <DetailItem label={t('detail.attackType')}>{log.attack_type}</DetailItem>}
          {exploitRule && (
            <DetailItem label={t('detail.exploitRule', { defaultValue: 'Exploit 규칙' })} className="col-span-2">
              {exploitRuleName && <span className="block">{exploitRuleName}</span>}
              <span className={exploitRuleName ? 'block wrap-anywhere font-mono text-caption text-fg-muted' : 'block wrap-anywhere font-mono'}>
                {exploitRule}
              </span>
            </DetailItem>
          )}
          {log.block_reason === 'bot_filter' && log.bot_category && (
            <DetailItem label={t('detail.botCategory', { defaultValue: '봇 분류' })}>
              {t(`bots.${BOT_CATEGORY_KEY[log.bot_category] ?? log.bot_category}`, { defaultValue: log.bot_category })}
            </DetailItem>
          )}
          {log.block_reason === 'uri_block' && log.request_uri && (
            <DetailItem label={t('detail.matchedURI', { defaultValue: '매칭된 URI' })} mono className="col-span-2">
              {log.request_uri}
            </DetailItem>
          )}
        </DetailGrid>
      )}
    </Section>
  );
}

/** How far either side of the request the WAF events link looks. */
const WAF_EVENTS_WINDOW_MS = 60 * 60 * 1000;

/** Says what is known and points at the WAF events of this address and host around that time. */
function UnrecordedBlockLine({ log, onLeave }: { log: Log; onLeave: (to: string) => void }) {
  const { t } = useTranslation('logs');
  if (!isUnrecordedBlock(log)) return null;
  const params = new URLSearchParams();
  if (log.client_ip) params.set('client_ip', log.client_ip);
  if (log.host) params.set('host', log.host);
  const at = new Date(log.timestamp).getTime();
  if (!Number.isNaN(at)) {
    params.set('start_time', new Date(at - WAF_EVENTS_WINDOW_MS).toISOString());
    params.set('end_time', new Date(at + WAF_EVENTS_WINDOW_MS).toISOString());
  }
  const to = `/logs/waf-events?${params}`;
  return (
    <Section>
      <p className="flex items-start gap-1.5 text-sm text-fg-muted">
        <IconInfo size={16} className="mt-0.5 shrink-0" aria-hidden="true" />
        <span>
          <Trans
            t={t}
            i18nKey="detail.unrecordedBlock"
            components={{ events: <OfferedLink to={to} onNavigate={() => onLeave(to)} /> }}
          />
        </span>
      </p>
    </Section>
  );
}

// The lookup says whether the address is still blocked and what else stops it.
function WhyBlockedLink({ log, onLeave }: { log: Log; onLeave: (to: string) => void }) {
  const { t } = useTranslation('logs');
  const blocked = (log.block_reason && log.block_reason !== 'none') || isUnrecordedBlock(log);
  if (!blocked || !log.host || !log.client_ip) return null;
  const to = `/waf/block-check?${new URLSearchParams({ host: log.host, ip: log.client_ip })}`;
  return (
    <p className="text-sm text-fg-muted">
      <Trans t={t} i18nKey="detail.whyBlocked" components={{ check: <OfferedLink to={to} onNavigate={() => onLeave(to)} /> }} />
    </p>
  );
}

const BACKEND_ERRORS = [502, 503, 504];

// What a gateway error means and what to check first.
function BackendErrorLine({ log }: { log: Log }) {
  const { t } = useTranslation('logs');
  if (!log.upstream_addr || !log.status_code || !BACKEND_ERRORS.includes(log.status_code)) return null;
  return <Notice tone="warning">{t(`detail.backendErrors.${log.status_code}`)}</Notice>;
}

// Access-log specific body: why it was blocked, the response, the backend, the client.
export function AccessLogBody({ log, onLeave }: { log: Log; onLeave: (to: string) => void }) {
  const { t } = useTranslation('logs');
  const addrParts = (log.upstream_addr || '').split(',').map((p) => p.trim()).filter(Boolean);
  const statusParts = (log.upstream_status || '').split(',').map((p) => p.trim()).filter(Boolean);
  const attempts = addrParts.map((addr, idx) => ({ addr, status: statusParts[idx] || '-' }));
  const final = attempts[attempts.length - 1];
  const hasRetries = attempts.length > 1;

  return (
    <>
      <BlockReasonSummary log={log} />
      <UnrecordedBlockLine log={log} onLeave={onLeave} />
      <WhyBlockedLink log={log} onLeave={onLeave} />
      <BackendErrorLine log={log} />
      <Section>
        <DetailGrid>
          <DetailItem label={t('detail.method')}>{log.request_method ? <MethodBadge method={log.request_method} /> : '-'}</DetailItem>
          <DetailItem label={t('detail.status')}>{log.status_code ? <StatusCodeBadge code={log.status_code} /> : '-'}</DetailItem>
          <DetailItem label={t('detail.protocol')} mono>
            {log.request_protocol || '-'}
          </DetailItem>
          <DetailItem label={t('detail.responseSize')} className="tabular-nums">
            {log.body_bytes_sent ? formatBytes(log.body_bytes_sent) : '-'}
          </DetailItem>
          <DetailItem label={t('detail.requestTime')} className="tabular-nums">
            {log.request_time ? `${log.request_time}s` : '-'}
          </DetailItem>
        </DetailGrid>
      </Section>
      {addrParts.length > 0 && (
        <Section
          level={4}
          title={t('detail.upstream')}
          action={
            hasRetries && (
              <Badge tone="warning">↻ {t('detail.upstreamRetryCount', { count: attempts.length - 1 })}</Badge>
            )
          }
        >
          <DetailGrid columns="sm:grid-cols-2">
            <DetailItem label={t('detail.upstreamFinal')} mono copy={final.addr}>
              {final.addr}
            </DetailItem>
            <DetailItem label={t('detail.status')} mono>
              {final.status}
            </DetailItem>
          </DetailGrid>
          {hasRetries && (
            <div>
              <span className="mb-1 block text-caption text-fg-subtle">{t('detail.upstreamPath')}</span>
              <ol className="space-y-1 font-mono text-caption text-fg">
                {attempts.map((attempt, idx) => (
                  <li key={idx} className="flex items-center gap-2">
                    <span className="min-w-[1.5rem] text-fg-subtle">{idx + 1}.</span>
                    <span className="wrap-anywhere">{attempt.addr}</span>
                    <span className="text-fg-subtle">→</span>
                    <span>{attempt.status}</span>
                  </li>
                ))}
              </ol>
            </div>
          )}
        </Section>
      )}
      <Section level={4} title={t('detail.clientInfo')}>
        <dl className="flex flex-col gap-3">
          <DetailItem label={t('detail.userAgent')} mono copy={log.http_user_agent || undefined}>
            {log.http_user_agent || '-'}
          </DetailItem>
          <DetailItem label={t('detail.referer')} mono copy={log.http_referer || undefined}>
            {log.http_referer || '-'}
          </DetailItem>
        </dl>
      </Section>
    </>
  );
}

// ModSec-log specific body (identifying fields)
export function ModsecLogBody({ log, children }: { log: Log; children?: ReactNode }) {
  const { t } = useTranslation('logs');
  const action =
    log.action_taken === 'excluded'
      ? { tone: 'neutral' as const, label: t('table.logType.pass') }
      : log.action_taken === 'blocked'
        ? { tone: 'danger' as const, label: t('table.logType.blocked') }
        : {
            tone: 'warning' as const,
            label: !log.action_taken || log.action_taken === 'logged' ? t('table.logType.logged') : log.action_taken,
          };
  return (
    <Section level={4} title={t('detail.ruleMessage')} action={<Badge tone={action.tone}>{action.label}</Badge>}>
      {log.rule_message && <p className="text-sm font-medium text-fg">{log.rule_message}</p>}
      <DetailGrid>
        <DetailItem label={t('detail.ruleId')} mono copy={log.rule_id ? String(log.rule_id) : undefined}>
          {log.rule_id || '-'}
        </DetailItem>
        <DetailItem label={t('detail.severity')}>{log.rule_severity || '-'}</DetailItem>
        {log.attack_type && (
          <DetailItem label={t('detail.attackType')} className="col-span-2">
            {log.attack_type}
          </DetailItem>
        )}
      </DetailGrid>
      <RequestURIBlock uri={log.request_uri} />
      {children}
    </Section>
  );
}
