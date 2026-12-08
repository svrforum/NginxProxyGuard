import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import {
  confirmProxyHostDNS,
  updateURIBlock,
  removeURIBlockRule,
  addURIBlockRule,
  bulkAddURIBlockRule,
  deleteURIBlock,
  type URIBlockWithHost,
} from '../../api/security'
import { isNginxReloadRefusal, type ApiError } from '../../api/client'
import type { URIBlockRule, URIMatchType, AddURIBlockRuleRequest } from '../../types/security'
import { usePermissions } from '../../hooks/usePermissions'
import { useDiscardGuard } from '../../hooks/useDiscardGuard'
import { RuleExceptionIPs } from './RuleExceptionIPs'
import { RuleForm, type RuleTemplate } from './RuleForm'
import { RuleRow } from './RuleRow'
import { ExceptionIPList } from './ExceptionIPList'
import { DnsHostnamesField } from '../common/dns/DnsHostnamesField'
import { dnsNamesErrorsOf, type DnsNamesError } from '../common/dns/dnsListField'
import { DATE_TIME, formatDateTime } from '../../utils/dateTime'
import { ErrorBanner } from '../proxy-host-list/ErrorBanner'
import {
  Button,
  Checkbox,
  IconPlus,
  IconTrash,
  ModalBody,
  ModalFooter,
  ModalHeader,
  ModalShell,
  Notice,
  Section,
  Switch,
  useConfirm,
} from '../ui'

interface HostDetailModalProps {
  block: URIBlockWithHost
  proxyHostsCount: number
  onClose: () => void
}

type BlockData = { enabled: boolean; rules: URIBlockRule[]; exception_ips: string[]; allow_private_ips: boolean }

export function HostDetailModal({ block: editingBlock, proxyHostsCount, onClose }: HostDetailModalProps) {
  const { t, i18n } = useTranslation(['waf', 'dnsEntries', 'common'])
  const confirm = useConfirm()
  const queryClient = useQueryClient()
  const titleId = useId()
  // The host's URI block PUT and its confirm route need proxy:write (#320).
  const { can } = usePermissions()
  // The block belongs to the host: proxy:write changes it, proxy:delete removes
  // a rule or the block, and "apply to all hosts" is waf:write. A viewer reads
  // the dialog with those controls disabled. (#222)
  const canWrite = can('proxy:write')
  const canDelete = can('proxy:delete')
  const canApplyToAll = can('waf:write')
  const [showAddRuleForm, setShowAddRuleForm] = useState(false)
  const [newPattern, setNewPattern] = useState('')
  const [newMatchType, setNewMatchType] = useState<URIMatchType>('prefix')
  const [newDescription, setNewDescription] = useState('')
  const [applyToAllHosts, setApplyToAllHosts] = useState(false)
  const [editAllowPrivateIPs, setEditAllowPrivateIPs] = useState(editingBlock.allow_private_ips)
  // Results that used to arrive as browser alerts, and failures that showed nothing.
  const [bulkResult, setBulkResult] = useState<{ tone: 'success' | 'danger'; message: string } | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)
  const failed = (err: unknown) => setActionError(err instanceof Error ? err.message : String(err))

  const current = (patch: Partial<BlockData> = {}): BlockData => ({
    enabled: editingBlock.enabled,
    rules: editingBlock.rules,
    exception_ips: editingBlock.exception_ips,
    allow_private_ips: editingBlock.allow_private_ips,
    ...patch,
  })

  const updateMutation = useMutation({
    mutationFn: async ({ proxyHostId, data }: { proxyHostId: string; data: BlockData }) => updateURIBlock(proxyHostId, data),
    onMutate: () => setActionError(null),
    // Settled after the refetch, so a rule's allowed IPs saved next (#343) start from the saved block.
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['uri-blocks'] }),
    onError: failed,
  })

  // Exception domains (#320). Each change saves at once, like the IPs. The
  // names shown are the edit until the refetched block carries it, and stay
  // the edit after a refusal, so the refused chip is marked.
  const [draftNames, setDraftNames] = useState<string[] | null>(null)
  const [nameErrors, setNameErrors] = useState<DnsNamesError[]>([])
  const [namesRefusal, setNamesRefusal] = useState<ApiError | null>(null)
  const names = draftNames ?? editingBlock.exception_hostnames ?? []
  const namesMutation = useMutation({
    mutationFn: async (next: string[]) => updateURIBlock(editingBlock.proxy_host_id, { ...current(), exception_hostnames: next }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ['uri-blocks'] })
      setDraftNames(null)
    },
    onError: async (err, next) => {
      // Saved, but nginx refused to load it: show the saved state and why.
      if (isNginxReloadRefusal(err)) {
        setNamesRefusal(err)
        await queryClient.invalidateQueries({ queryKey: ['uri-blocks'] })
        setDraftNames(null)
        return
      }
      const refused = dnsNamesErrorsOf(err, 'exception_hostnames', next)
      setNameErrors(refused.length > 0 ? refused : [{ message: t('dnsEntries:listErrors.saveFailed', { detail: err instanceof Error ? err.message : '' }) }])
    },
  })
  const changeNames = (next: string[]) => {
    setDraftNames(next)
    setNameErrors([])
    setNamesRefusal(null)
    namesMutation.mutate(next)
  }

  const removeRuleMutation = useMutation({
    mutationFn: async ({ proxyHostId, ruleId }: { proxyHostId: string; ruleId: string }) => removeURIBlockRule(proxyHostId, ruleId),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['uri-blocks'] }) },
    onError: failed,
  })

  const addRuleMutation = useMutation({
    mutationFn: async ({ proxyHostId, rule }: { proxyHostId: string; rule: AddURIBlockRuleRequest }) => addURIBlockRule(proxyHostId, rule),
    onSuccess: () => { queryClient.invalidateQueries({ queryKey: ['uri-blocks'] }); resetAddRuleForm() },
    onError: failed,
  })

  const bulkAddRuleMutation = useMutation({
    mutationFn: async (rule: { pattern: string; match_type: URIMatchType; description?: string }) => bulkAddURIBlockRule({ pattern: rule.pattern, match_type: rule.match_type, description: rule.description }),
    onSuccess: (data) => {
      queryClient.invalidateQueries({ queryKey: ['uri-blocks'] })
      queryClient.invalidateQueries({ queryKey: ['uri-block-history'] })
      resetAddRuleForm()
      setBulkResult({ tone: 'success', message: t('uriBlock.bulkAdd.success', { count: data.added_count, total: data.total_hosts }) })
    },
    onError: (error) => setBulkResult({ tone: 'danger', message: t('uriBlock.bulkAdd.failed', { error: (error as Error).message }) }),
  })

  const deleteURIBlockMutation = useMutation({
    mutationFn: async (proxyHostId: string) => deleteURIBlock(proxyHostId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['uri-blocks'] })
      queryClient.invalidateQueries({ queryKey: ['uri-block-history'] })
      onClose()
    },
    onError: failed,
  })

  // Closing asks before throwing away a rule typed into the add form, however
  // the dialog is closed: the footer button is the dialog's close, not a cancel.
  const requestClose = useDiscardGuard(
    JSON.stringify([newPattern, newMatchType, newDescription, applyToAllHosts]),
    onClose,
    { title: t('uriBlock.discardConfirm'), confirmLabel: t('uriBlock.discard') },
    addRuleMutation.isPending || bulkAddRuleMutation.isPending,
  )

  const resetAddRuleForm = () => { setNewPattern(''); setNewMatchType('prefix'); setNewDescription(''); setApplyToAllHosts(false) }

  const handleAddRule = () => {
    if (!newPattern.trim()) return
    setBulkResult(null)
    if (applyToAllHosts) {
      bulkAddRuleMutation.mutate({ pattern: newPattern.trim(), match_type: newMatchType, description: newDescription.trim() || undefined })
    } else {
      addRuleMutation.mutate({ proxyHostId: editingBlock.proxy_host_id, rule: { pattern: newPattern.trim(), match_type: newMatchType, description: newDescription.trim() || undefined, enabled: true } })
    }
  }

  const handleToggleEnabled = () => {
    updateMutation.mutate({ proxyHostId: editingBlock.proxy_host_id, data: current({ enabled: !editingBlock.enabled }) })
  }

  // A rule's own exception IPs (#343) save at once, like the block's.
  const saveRuleExceptionIPs = (ruleId: string, ips: string[]) =>
    updateMutation.mutateAsync({ proxyHostId: editingBlock.proxy_host_id, data: current({ rules: editingBlock.rules.map((r) => (r.id === ruleId ? { ...r, exception_ips: ips } : r)) }) })

  const handleRemoveRule = async (rule: URIBlockRule) => {
    const ok = await confirm({
      title: t('uriBlock.confirmDelete'),
      description: <code className="font-mono break-all">{rule.pattern}</code>,
      confirmLabel: t('common:buttons.delete'),
      tone: 'danger',
    })
    if (ok) removeRuleMutation.mutate({ proxyHostId: editingBlock.proxy_host_id, ruleId: rule.id })
  }

  const handleDeleteHost = async () => {
    const ok = await confirm({
      title: t('uriBlock.confirmDeleteHost', { host: editingBlock.domain_names[0] }),
      confirmLabel: t('common:buttons.delete'),
      tone: 'danger',
    })
    if (ok) deleteURIBlockMutation.mutate(editingBlock.proxy_host_id)
  }

  const noPermission = t('common:noPermission')

  const templates: RuleTemplate[] = [
    { pattern: '/wp-admin', matchType: 'prefix', description: t('uriBlock.templates.wpAdmin') },
    { pattern: '/xmlrpc.php', matchType: 'exact', description: t('uriBlock.templates.xmlrpc') },
    { pattern: '/wp-login.php', matchType: 'exact', description: t('uriBlock.templates.wpLogin') },
    { pattern: '\\.php$', matchType: 'regex', description: t('uriBlock.templates.php') },
    { pattern: '/.env', matchType: 'prefix', description: t('uriBlock.templates.env') },
  ]

  return (
    <ModalShell isOpen onClose={requestClose} closeOnBackdrop={false} labelledById={titleId} panelClassName="max-w-2xl" bodyScroll>
      <ModalHeader
        titleId={titleId}
        title={<span className="block truncate" title={editingBlock.domain_names[0]}>{editingBlock.domain_names[0]}</span>}
        subtitle={t('uriBlock.hostModal.subtitle')}
        onClose={requestClose}
        closeLabel={t('common:buttons.close')}
      />

      <ModalBody>
        {actionError && <ErrorBanner title={t('common:messages.saveFailed')} detail={actionError} onDismiss={() => setActionError(null)} />}

        <Section
          title={t('uriBlock.hostModal.enableBlocking')}
          description={t('uriBlock.hostModal.enableBlockingDesc')}
          action={
            <Switch
              checked={editingBlock.enabled}
              onChange={handleToggleEnabled}
              disabled={updateMutation.isPending || !canWrite}
              title={canWrite ? undefined : noPermission}
              aria-label={t('uriBlock.hostModal.enableBlocking')}
            />
          }
        />

        <Section
          title={`${t('uriBlock.hostModal.rules')} (${editingBlock.rules.length})`}
          action={
            <Button
              size="sm"
              variant="ghost"
              leadingIcon={<IconPlus />}
              aria-expanded={showAddRuleForm}
              onClick={() => setShowAddRuleForm(!showAddRuleForm)}
              disabled={!canWrite}
              title={canWrite ? undefined : noPermission}
            >
              {t('uriBlock.addRule')}
            </Button>
          }
        >
          {showAddRuleForm && (
            <RuleForm
              pattern={newPattern}
              onPatternChange={setNewPattern}
              matchType={newMatchType}
              onMatchTypeChange={setNewMatchType}
              description={newDescription}
              onDescriptionChange={setNewDescription}
              onAdd={handleAddRule}
              isPending={addRuleMutation.isPending || bulkAddRuleMutation.isPending}
              templates={templates}
            >
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                <Checkbox
                  checked={applyToAllHosts}
                  onChange={(e) => setApplyToAllHosts(e.target.checked)}
                  disabled={!canApplyToAll}
                  title={canApplyToAll ? undefined : noPermission}
                  label={t('uriBlock.bulkAdd.applyToAll')}
                />
                {applyToAllHosts && (
                  <span className="text-caption text-warning">{t('uriBlock.bulkAdd.willApplyToAll', { count: proxyHostsCount })}</span>
                )}
              </div>
            </RuleForm>
          )}
          {bulkResult && (
            <Notice tone={bulkResult.tone} role={bulkResult.tone === 'success' ? 'status' : 'alert'}>
              {bulkResult.message}
            </Notice>
          )}

          {editingBlock.rules.length === 0 ? (
            <p className="py-4 text-center text-sm text-fg-subtle">{t('uriBlock.noRules')}</p>
          ) : (
            <ul className="flex flex-col divide-y divide-subtle">
              {editingBlock.rules.map((rule: URIBlockRule) => (
                <RuleRow
                  key={rule.id}
                  matchType={rule.match_type}
                  pattern={rule.pattern}
                  description={rule.description}
                  enabled={rule.enabled}
                >
                  <RuleExceptionIPs
                    ips={rule.exception_ips}
                    onSave={(ips) => saveRuleExceptionIPs(rule.id, ips)}
                    readOnly={!canWrite}
                  />
                  <Button
                    size="sm"
                    variant="danger"
                    leadingIcon={<IconTrash />}
                    disabled={removeRuleMutation.isPending || !canDelete}
                    title={canDelete ? undefined : noPermission}
                    onClick={() => handleRemoveRule(rule)}
                  >
                    {t('common:buttons.delete')}
                  </Button>
                </RuleRow>
              ))}
            </ul>
          )}
        </Section>

        <Section title={t('uriBlock.exceptionIPs')} description={t('uriBlock.hostModal.exceptionIPsDesc')}>
          <ExceptionIPList
            ips={editingBlock.exception_ips}
            disabled={updateMutation.isPending || !canWrite}
            onAdd={(ip) => updateMutation.mutate({ proxyHostId: editingBlock.proxy_host_id, data: current({ exception_ips: [...editingBlock.exception_ips, ip] }) })}
            onRemove={(ip) => updateMutation.mutate({ proxyHostId: editingBlock.proxy_host_id, data: current({ exception_ips: editingBlock.exception_ips.filter((i) => i !== ip) }) })}
          />
        </Section>

        {/* Exception domains (#320) */}
        <Section>
          <DnsHostnamesField
            names={names}
            onChange={changeNames}
            statuses={editingBlock.exception_hostname_status}
            canWrite={canWrite}
            disabled={namesMutation.isPending}
            errors={nameErrors}
            onConfirm={(req) => confirmProxyHostDNS(editingBlock.proxy_host_id, req)}
            onRefetch={() => queryClient.invalidateQueries({ queryKey: ['uri-blocks'] })}
            note={
              <>
                <p>{t('dnsEntries:notes.uriBlock')}</p>
                {editingBlock.exception_hostnames_skipped && (
                  <p data-testid="dns-exception-skipped" className="mt-1 font-semibold text-warning">{t('dnsEntries:notes.uriBlockSkipped')}</p>
                )}
              </>
            }
          />
          {namesRefusal && (
            <Notice tone="warning" role="status">
              <p>{t('dnsEntries:listErrors.reloadRejected')}</p>
              {namesRefusal.details && <p className="mt-1 break-all font-mono text-caption">{namesRefusal.details}</p>}
            </Notice>
          )}
        </Section>

        {/* Saves at once, so it is a switch. */}
        <Section title={t('uriBlock.hostModal.settings')}>
          <div className="flex items-start justify-between gap-4">
            <div className="min-w-0">
              <p className="text-sm font-semibold text-fg">{t('uriBlock.allowPrivateIPs')}</p>
              <p className="text-caption text-fg-subtle">{t('uriBlock.hostModal.allowPrivateIPsDesc')}</p>
            </div>
            <Switch
              checked={editAllowPrivateIPs}
              aria-label={t('uriBlock.allowPrivateIPs')}
              disabled={updateMutation.isPending || !canWrite}
              title={canWrite ? undefined : noPermission}
              onChange={(checked) => {
                setEditAllowPrivateIPs(checked)
                updateMutation.mutate({ proxyHostId: editingBlock.proxy_host_id, data: current({ allow_private_ips: checked }) })
              }}
            />
          </div>
        </Section>

        <p className="text-caption text-fg-subtle">
          {t('uriBlock.updatedAt')}: {formatDateTime(editingBlock.updated_at, DATE_TIME, i18n.language)}
        </p>
      </ModalBody>

      <ModalFooter>
        <Button
          variant="danger"
          className="me-auto"
          leadingIcon={<IconTrash />}
          loading={deleteURIBlockMutation.isPending}
          onClick={handleDeleteHost}
          disabled={!canDelete}
          title={canDelete ? undefined : noPermission}
        >
          {t('common:buttons.delete')}
        </Button>
        <Button onClick={requestClose}>{t('common:buttons.close')}</Button>
      </ModalFooter>
    </ModalShell>
  )
}
