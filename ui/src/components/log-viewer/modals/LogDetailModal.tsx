import React, { useId, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router-dom';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useDiscardGuard } from '../../../hooks/useDiscardGuard';
import { usePermissions } from '../../../hooks/usePermissions';
import { disableWAFRuleByHost, disableGlobalWAFRule, RuleAlreadyDisabledError } from '../../../api/waf';
import { banIP, addURIBlockRule } from '../../../api/security';
import { api } from '../../../api/client';
import { fetchLogDetail } from '../../../api/logs';
import type { Log } from '../../../types/log';
import type { URIMatchType } from '../../../types/security';
import { RelatedLogsModal } from './RelatedLogsModal';
import { useActiveBans } from './activeBans';
import { LogDetailSummary, LogDetailGeoIP } from './LogDetailHeader';
import { FilterMatchPanel } from './FilterMatchPanel';
import {
  BanIPForm,
  BlockURIForm,
  DisableRuleForm,
  AccessLogBody,
  ModsecLogBody,
} from './LogDetailBody';
import { StreamLogBody } from './StreamLogBody';
import { LogRawBlock, ErrorMessageBlock, ViewAccessLogButton } from './LogRawBlock';
import { RequestURIBlock } from './RequestURIBlock';
import { LogTypeBadge } from '../badges';
import { ModalShell } from '../../common/ModalShell';
import { Button, IconBan, ModalBody, ModalHeader, Notice, Section } from '../../ui';

/** Outcome of an action taken from the dialog, shown next to the action instead of an alert(). */
type Result = { tone: 'success' | 'danger' | 'warning'; text: string } | null;

function ResultNotice({ result }: { result: Result }) {
  if (!result) return null;
  return (
    <Notice tone={result.tone} role={result.tone === 'danger' ? 'alert' : 'status'}>
      {result.text}
    </Notice>
  );
}

const noop = () => {};

/** Asked for the form, so it opens on it and not on the top of the event. */
const showForm = (el: HTMLDivElement | null) => el?.scrollIntoView({ block: 'start' });

/** The path of the request: the whole host is the widest choice, so it is left to the operator. */
function requestScope(log: Log): { scope: 'host' | 'uri'; value: string } {
  const path = log.request_uri?.split('?')[0] ?? '/';
  return path === '/' ? { scope: 'host', value: '' } : { scope: 'uri', value: path };
}

interface LogDetailModalProps {
  log: Log;
  onClose: () => void;
  onRuleDisabled?: () => void;
  /** Opens on the form that excepts the WAF rule. */
  startWithException?: boolean;
}

export function LogDetailModal({ log: row, onClose, onRuleDisabled, startWithException = false }: LogDetailModalProps) {
  const { t } = useTranslation('logs');
  const queryClient = useQueryClient();
  const titleId = useId();
  // Banning, blocking a URI and disabling a rule all need waf:write; a role
  // without it reads the log and sees the buttons disabled with the reason.
  const { can, isLoading: permissionsLoading } = usePermissions();
  const canWaf = can('waf:write');
  const noPermission = canWaf ? undefined : t('common:noPermission');
  const [banResult, setBanResult] = useState<Result>(null);
  const [uriResult, setURIResult] = useState<Result>(null);
  const [ruleResult, setRuleResult] = useState<Result>(null);
  // The list leaves some columns out (protocol, referer, port, ...); fetch them
  // for this row and show the row as it is until they arrive (#389).
  const { data: detail } = useQuery({
    queryKey: ['logDetail', row.id, row.created_at],
    queryFn: () => fetchLogDetail(row.id, row.created_at),
    staleTime: Infinity,
  });
  const log = useMemo(() => (detail ? { ...row, ...detail } : row), [row, detail]);
  const { bans, known: bansKnown, checked: bansChecked } = useActiveBans(log.client_ip);
  const [showRelatedLogs, setShowRelatedLogs] = useState(false);
  const [disableReason, setDisableReason] = useState('');
  // Scope of a per-host rule exclusion (#231).
  const [ruleScope, setRuleScope] = useState<'host' | 'uri' | 'param'>(requestScope(row).scope);
  const [scopeValue, setScopeValue] = useState(requestScope(row).value);
  // Rules picked from the event's full contributing list (#306).
  const [selectedRules, setSelectedRules] = useState<number[]>([]);
  const [showDisableForm, setShowDisableForm] = useState(startWithException && !!row.rule_id && canWaf);
  const [isGlobalDisable, setIsGlobalDisable] = useState(!log.host);
  const [showBanForm, setShowBanForm] = useState(false);
  const [banReason, setBanReason] = useState('');
  const [banDuration, setBanDuration] = useState<number | undefined>(undefined);
  const [isGlobalBan, setIsGlobalBan] = useState(false);

  const [showBlockURIForm, setShowBlockURIForm] = useState(false);
  const [uriMatchType, setURIMatchType] = useState<URIMatchType>('exact');
  const [uriDescription, setURIDescription] = useState('');
  const [proxyHostId, setProxyHostId] = useState<string | null>(null);

  // Fetch proxy host ID for the current host
  const { data: hostData } = useQuery({
    queryKey: ['proxyHostByDomain', log.host],
    queryFn: async () => {
      if (!log.host) return null;
      const response = await api.get<{ id: string }>(`/api/v1/proxy-hosts/by-domain/${encodeURIComponent(log.host)}`);
      return response.id || null;
    },
    // Also when the address has a per-host ban: whether it is this host's
    // decides if "Ban this IP" is still offered.
    enabled:
      !!log.host &&
      (showBlockURIForm || showBanForm || (!permissionsLoading && can('proxy:read') && bans.some((b) => b.proxy_host_id))),
    staleTime: 60000,
  });

  // Update proxyHostId when data is fetched
  React.useEffect(() => {
    if (hostData) {
      setProxyHostId(hostData);
    }
  }, [hostData]);

  const banMutation = useMutation({
    mutationFn: () => {
      if (!log.client_ip) {
        throw new Error('Missing client IP');
      }
      const banData: { ip_address: string; reason?: string; ban_time?: number; proxy_host_id?: string } = {
        ip_address: log.client_ip,
        reason: banReason || `Banned from log viewer - ${log.request_uri || 'N/A'}`,
        ban_time: banDuration,
      };
      // Only add proxy_host_id if it's a per-host ban (not global)
      if (!isGlobalBan && proxyHostId) {
        banData.proxy_host_id = proxyHostId;
      }
      return banIP(banData);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['banned-ips'] });
      setBanResult({
        tone: 'success',
        text: isGlobalBan
          ? t('banIP.successGlobal', { ip: log.client_ip, defaultValue: '{{ip}}가 전역 차단되었습니다.' })
          : t('banIP.success', { ip: log.client_ip }),
      });
      setShowBanForm(false);
      setBanReason('');
      setBanDuration(undefined);
      setIsGlobalBan(false);
    },
    onError: (error) => {
      setBanResult({ tone: 'danger', text: t('banIP.failed', { error: (error as Error).message }) });
    },
  });

  const blockURIMutation = useMutation({
    mutationFn: () => {
      if (!proxyHostId) {
        throw new Error('Missing proxy host ID');
      }
      if (!log.request_uri) {
        throw new Error('Missing URI');
      }
      return addURIBlockRule(proxyHostId, {
        pattern: log.request_uri,
        match_type: uriMatchType,
        description: uriDescription || `Blocked from log viewer`,
        enabled: true,
      });
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['uriBlock', proxyHostId] });
      setURIResult({ tone: 'success', text: t('blockURI.success', { uri: log.request_uri }) });
      setShowBlockURIForm(false);
      setURIDescription('');
      setURIMatchType('exact');
    },
    onError: (error) => {
      setURIResult({ tone: 'danger', text: t('blockURI.failed', { error: (error as Error).message }) });
    },
  });

  const disableMutation = useMutation({
    mutationFn: async () => {
      if (!log.rule_id) {
        throw new Error('Missing rule_id');
      }
      if (isGlobalDisable) {
        // Global disable - applies to all hosts
        await disableGlobalWAFRule(log.rule_id, {
          rule_id: log.rule_id,
          rule_category: log.attack_type,
          rule_description: log.rule_message,
          reason: disableReason || t('messages.disabledReasonDefault'),
        });
        return { global: true, done: 1, already: 0, ids: [log.rule_id], scope: 'host' as const, value: '' };
      } else {
        // Per-host disable — every rule the operator picked from the event's
        // contributing list, falling back to the row's own rule when that
        // list could not be read. CRS blocks on the sum of several rules, so
        // disabling only the one the row names usually left the request
        // blocked under the next number (#306).
        if (!log.host) {
          throw new Error('Missing host');
        }
        const ids = selectedRules.length ? selectedRules : [log.rule_id];
        let done = 0;
        let already = 0;
        for (const id of ids) {
          try {
            await disableWAFRuleByHost({
              host: log.host,
              rule_id: id,
              rule_category: id === log.rule_id ? log.attack_type : undefined,
              rule_description: id === log.rule_id ? log.rule_message : undefined,
              reason: disableReason || t('messages.disabledReasonDefault'),
              scope_type: ruleScope,
              scope_value: ruleScope === 'host' ? '' : scopeValue.trim(),
            });
            done++;
          } catch (err) {
            // Already disabled for this scope: the goal is met, keep going.
            if (err instanceof RuleAlreadyDisabledError) {
              already++;
              continue;
            }
            throw err;
          }
        }
        return { global: false, done, already, ids, scope: ruleScope, value: scopeValue.trim() };
      }
    },
    onSuccess: (result) => {
      queryClient.invalidateQueries({ queryKey: ['waf-event-rules', log.id] });
      queryClient.invalidateQueries({ queryKey: ['global-waf-rules'] });
      queryClient.invalidateQueries({ queryKey: ['waf-rules'] });
      queryClient.invalidateQueries({ queryKey: ['waf-hosts'] });
      // Nothing new was written: every rule was already disabled for this
      // scope. Saying "disabled" here would repeat the #306 confusion.
      if (result.done === 0) {
        setRuleResult({ tone: 'warning', text: t('messages.rulesAlreadyDisabled') });
        onRuleDisabled?.();
        setShowDisableForm(false);
        return;
      }
      // Decide the wording from what was SUBMITTED, not from live form state:
      // the scope toggles stay clickable while the requests are in flight, and
      // flipping one mid-submit used to report a per-host exclusion as global.
      setRuleResult({ tone: 'success', text: result.global
        ? t('messages.ruleDisabledGlobal', { ruleId: log.rule_id, defaultValue: '규칙 {{ruleId}}가 전역 비활성화되었습니다.' })
        : result.ids.length > 1
          ? t('messages.rulesDisabledMany', { done: result.done, already: result.already, host: log.host })
        // A uri scope of "/" is normalised to host by the API, so report what
        // actually happened rather than what was clicked. (#286)
        : result.scope === 'host' || result.value === '/'
          ? t('messages.ruleDisabled', { ruleId: result.ids[0], host: log.host })
          // Saying "disabled for this host" after the operator deliberately
          // picked one path contradicts what the scope hint just promised.
          : t('messages.ruleDisabledScoped', { ruleId: result.ids[0], host: log.host, scope: result.value }) });
      onRuleDisabled?.();
      setShowDisableForm(false);
      setDisableReason('');
      setRuleScope('host');
      setScopeValue('');
      setSelectedRules([]);
      setIsGlobalDisable(!log.host);
    },
    onError: (error) => {
      setRuleResult({ tone: 'danger', text: t('messages.ruleDisableFailed', { error: (error as Error).message }) });
    },
  });

  const handleDisableRule = () => {
    if (!isGlobalDisable && !log.host) {
      setRuleResult({ tone: 'danger', text: t('messages.cannotDisable') });
      return;
    }
    disableMutation.mutate();
  };

  // Typed reasons are the only input worth asking about; the choices beside
  // them are one click to make again.
  const requestClose = useDiscardGuard(
    JSON.stringify([banReason, uriDescription, disableReason]),
    onClose,
    { title: t('detail.discardConfirm'), confirmLabel: t('detail.discard') },
    banMutation.isPending || blockURIMutation.isPending || disableMutation.isPending,
  );

  // Links to other pages (the banned-IP list, WAF events) close the dialog
  // first: the next page may be this same viewer, which would keep it open.
  // Typed reasons are asked about, as on close.
  const navigate = useNavigate();
  const leaveTarget = useRef<string | null>(null);
  const leave = useDiscardGuard(
    JSON.stringify([banReason, uriDescription, disableReason]),
    () => {
      onClose();
      if (leaveTarget.current) navigate(leaveTarget.current);
    },
    { title: t('detail.discardConfirm'), confirmLabel: t('detail.discard') },
    banMutation.isPending || blockURIMutation.isPending || disableMutation.isPending,
  );
  const leaveTo = (to: string) => {
    leaveTarget.current = to;
    leave();
  };

  const resetBanForm = () => {
    setShowBanForm(false);
    setBanReason('');
    setBanDuration(undefined);
    setIsGlobalBan(false);
  };

  return (
    <>
      {/* The related-logs dialog sits beside this one, not inside it: the panel's
          scale transition would trap a fixed child. While it is open, Esc and
          the backdrop belong to it alone. */}
      <ModalShell
        isOpen
        onClose={showRelatedLogs ? noop : requestClose}
        panelClassName="max-w-3xl"
        bodyScroll
        labelledById={titleId}
      >
        <ModalHeader
          title={t('detail.title')}
          titleId={titleId}
          onClose={requestClose}
          closeLabel={t('common:buttons.close')}
        >
          <LogTypeBadge type={log.log_type} />
        </ModalHeader>
        <ModalBody>
          <LogDetailSummary
            log={log}
            canBan={canWaf}
            banTitle={noPermission}
            banOpen={showBanForm}
            bans={bans}
            bansKnown={bansKnown}
            bansChecked={bansChecked}
            hostId={proxyHostId ?? undefined}
            onLeave={leaveTo}
            onBanResult={setBanResult}
            onBanClick={() => {
              setBanResult(null);
              if (showBanForm) resetBanForm();
              else setShowBanForm(true);
            }}
          >
            {showBanForm && log.client_ip && (
              <BanIPForm
                log={log}
                banReason={banReason}
                setBanReason={setBanReason}
                banDuration={banDuration}
                setBanDuration={setBanDuration}
                isGlobalBan={isGlobalBan}
                setIsGlobalBan={setIsGlobalBan}
                onSubmit={() => banMutation.mutate()}
                onCancel={resetBanForm}
                isPending={banMutation.isPending}
              />
            )}
            <ResultNotice result={banResult} />
          </LogDetailSummary>

          <LogDetailGeoIP log={log} />

          {/* Which subscription refused this request. The log records only that
              one did — nginx cannot say which. (#230) */}
          {log.block_reason === 'filter_subscription' && <FilterMatchPanel log={log} />}

          {log.log_type === 'access' && (
            <>
              <Section>
                <RequestURIBlock
                  uri={log.request_uri}
                  action={
                    log.request_uri && (
                      <Button
                        size="sm"
                        variant="ghost"
                        leadingIcon={<IconBan />}
                        aria-expanded={showBlockURIForm}
                        disabled={!canWaf}
                        title={noPermission ?? t('blockURI.clickToBlock')}
                        onClick={() => {
                          setURIResult(null);
                          setShowBlockURIForm(!showBlockURIForm);
                        }}
                      >
                        {t('blockURI.title')}
                      </Button>
                    )
                  }
                />
                {showBlockURIForm && log.request_uri && (
                  <BlockURIForm
                    log={log}
                    uriMatchType={uriMatchType}
                    setURIMatchType={setURIMatchType}
                    uriDescription={uriDescription}
                    setURIDescription={setURIDescription}
                    proxyHostId={proxyHostId}
                    onSubmit={() => blockURIMutation.mutate()}
                    onCancel={() => {
                      setShowBlockURIForm(false);
                      setURIDescription('');
                      setURIMatchType('exact');
                    }}
                    isPending={blockURIMutation.isPending}
                  />
                )}
                <ResultNotice result={uriResult} />
              </Section>

              <AccessLogBody log={log} onLeave={leaveTo} />
            </>
          )}

          {log.log_type === 'error' && <ErrorMessageBlock errorMessage={log.error_message} />}

          {log.log_type === 'stream' && <StreamLogBody log={log} />}

          {log.log_type === 'modsec' && (
            <ModsecLogBody log={log}>
              {log.rule_id && !showDisableForm && (
                <div>
                  <Button
                    size="sm"
                    variant="danger"
                    leadingIcon={<IconBan />}
                    disabled={!canWaf}
                    title={noPermission}
                    onClick={() => {
                      setRuleResult(null);
                      setRuleScope(requestScope(log).scope);
                      setScopeValue(requestScope(log).value);
                      setShowDisableForm(true);
                    }}
                  >
                    {t('disableRule.button')}
                  </Button>
                </div>
              )}
              {log.rule_id && showDisableForm && (
                <div ref={startWithException ? showForm : undefined} className="scroll-mt-4">
                  <DisableRuleForm
                    log={log}
                    disableReason={disableReason}
                    setDisableReason={setDisableReason}
                    isGlobalDisable={isGlobalDisable}
                    setIsGlobalDisable={setIsGlobalDisable}
                    ruleScope={ruleScope}
                    setRuleScope={setRuleScope}
                    scopeValue={scopeValue}
                    setScopeValue={setScopeValue}
                    selectedRules={selectedRules}
                    setSelectedRules={setSelectedRules}
                    onSubmit={handleDisableRule}
                    onCancel={() => setShowDisableForm(false)}
                    isPending={disableMutation.isPending}
                  />
                </div>
              )}
              <ResultNotice result={ruleResult} />
            </ModsecLogBody>
          )}

          {log.log_type === 'modsec' && <ViewAccessLogButton onClick={() => setShowRelatedLogs(true)} />}

          <LogRawBlock rawLog={log.raw_log} />
        </ModalBody>
      </ModalShell>

      {showRelatedLogs && (
        <RelatedLogsModal
          clientIp={log.client_ip}
          requestUri={log.request_uri}
          timestamp={log.timestamp.toString()}
          host={log.host}
          userAgent={log.http_user_agent}
          onClose={() => setShowRelatedLogs(false)}
        />
      )}
    </>
  );
}
