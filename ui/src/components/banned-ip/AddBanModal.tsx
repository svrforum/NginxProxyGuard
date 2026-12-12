import { useEffect, useId, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useQuery } from '@tanstack/react-query'
import { ApiError } from '../../api/client'
import { fetchProxyHosts } from '../../api/proxy-hosts'
import { isIPOrCIDR } from '../proxy-host/tabs/security/priorityAllowEntries'
import { BAN_DURATIONS } from './banDurations'
import { HelpTip } from '../common/HelpTip'
import { useDiscardGuard } from '../../hooks/useDiscardGuard'
import { Button, Field, Input, ModalBody, ModalFooter, ModalHeader, ModalShell, Notice, Radio, SearchInput, Select } from '../ui'

/** Hosts listed at once; the search reaches the rest. */
const HOST_PICKER_SIZE = 100

interface NewBan {
  ip_address: string
  reason: string
  ban_time: number
  proxy_host_id: string
}

interface AddBanModalProps {
  newBan: NewBan
  /** The last attempt's failure, or null. */
  error: Error | null
  isPending: boolean
  onChange: (next: NewBan) => void
  onClose: () => void
  onSubmit: (e: React.FormEvent) => void
}

export function AddBanModal({ newBan, error, isPending, onChange, onClose, onSubmit }: AddBanModalProps) {
  const { t } = useTranslation(['waf', 'proxyHost', 'common'])
  const titleId = useId()
  const radioName = useId()

  // Every host can be picked: the list is searched on the server instead of
  // stopping at the first 100 hosts as the old select did.
  const [hostSearchInput, setHostSearchInput] = useState('')
  const [hostSearch, setHostSearch] = useState('')
  useEffect(() => {
    const timer = setTimeout(() => setHostSearch(hostSearchInput.trim()), 300)
    return () => clearTimeout(timer)
  }, [hostSearchInput])
  const { data: hostsData, isLoading: hostsLoading } = useQuery({
    queryKey: ['proxyHostsForBan', hostSearch],
    queryFn: () => fetchProxyHosts(1, HOST_PICKER_SIZE, hostSearch),
  })
  const hosts = hostsData?.data || []
  // The picked host stays listed while a search that leaves it out is shown.
  const [picked, setPicked] = useState<{ id: string; name: string } | null>(null)
  const pickedHidden = !!picked && picked.id === newBan.proxy_host_id && !hosts.some((h) => h.id === picked.id)
  const pick = (id: string, name: string) => {
    setPicked(id ? { id, name } : null)
    onChange({ ...newBan, proxy_host_id: id })
  }
  const hostOption = (id: string, name: string) => (
    <label key={id || 'global'} className="flex cursor-pointer items-center gap-3 rounded-control-sm px-2.5 py-2 hover:bg-hover">
      <Radio name={radioName} checked={newBan.proxy_host_id === id} onChange={() => pick(id, name)} />
      <span className="min-w-0 truncate text-sm text-fg" title={name}>
        {name}
      </span>
    </label>
  )
  // Esc and × ask before throwing typed input away; Cancel stays a plain close.
  const requestClose = useDiscardGuard(
    JSON.stringify(newBan),
    onClose,
    { title: t('bannedIp.modal.discardConfirm'), confirmLabel: t('bannedIp.modal.discard') },
    isPending,
  )

  // An address the API would refuse is pointed out at its field before the
  // request; a refusal the API names a field for (400 with "field") is shown
  // at that field too, translated, until the value is changed.
  const ipRef = useRef<HTMLInputElement>(null)
  const reasonRef = useRef<HTMLInputElement>(null)
  const [ipChecked, setIpChecked] = useState<string | null>(null)
  const [submitted, setSubmitted] = useState<NewBan | null>(null)
  const refusedField = error instanceof ApiError && submitted ? error.field : undefined
  const ipError =
    ipChecked !== null && ipChecked === newBan.ip_address
      ? t('bannedIp.modal.ipInvalid')
      : refusedField === 'ip_address' && submitted?.ip_address === newBan.ip_address
        ? t('bannedIp.modal.ipInvalid')
        : undefined
  const reasonError =
    refusedField === 'reason' && submitted?.reason === newBan.reason ? t('bannedIp.modal.reasonInvalid') : undefined
  const fieldRefused = refusedField === 'ip_address' || refusedField === 'reason'
  useEffect(() => {
    if (refusedField === 'ip_address') ipRef.current?.focus()
    else if (refusedField === 'reason') reasonRef.current?.focus()
  }, [error, refusedField])

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    if (!isIPOrCIDR(newBan.ip_address.trim())) {
      setIpChecked(newBan.ip_address)
      ipRef.current?.focus()
      return
    }
    setIpChecked(null)
    setSubmitted(newBan)
    onSubmit(e)
  }

  return (
    <ModalShell isOpen onClose={requestClose} closeOnBackdrop={false} labelledById={titleId} panelClassName="max-w-md">
      <ModalHeader
        titleId={titleId}
        title={t('bannedIp.modal.title')}
        onClose={requestClose}
        closeLabel={t('common:buttons.close')}
      />
      <form onSubmit={handleSubmit}>
        <ModalBody variant="surface">
          <Field
            label={
              <span className="inline-flex items-center">
                {t('bannedIp.modal.ipLabel')}
                <HelpTip contentKey="help.bannedIp.ip" ns="waf" />
              </span>
            }
            error={ipError}
          >
            <Input
              ref={ipRef}
              type="text"
              value={newBan.ip_address}
              onChange={(e) => onChange({ ...newBan, ip_address: e.target.value })}
              placeholder={t('bannedIp.modal.ipPlaceholder')}
              className="font-mono"
              required
            />
          </Field>
          <Field group label={t('bannedIp.modal.hostLabel')} hint={t('bannedIp.modal.hostHint')}>
            {(control) => (
              <div className="flex flex-col gap-2">
                <SearchInput
                  value={hostSearchInput}
                  onChange={(e) => setHostSearchInput(e.target.value)}
                  onClear={() => setHostSearchInput('')}
                  clearLabel={t('proxyHost:list.clearSearch')}
                  aria-label={t('proxyHost:list.search')}
                  placeholder={t('proxyHost:list.search')}
                  size="sm"
                />
                <div role="radiogroup" {...control} className="max-h-48 overflow-y-auto rounded-control bg-well p-1">
                  {hostOption('', t('bannedIp.modal.globalBan'))}
                  {pickedHidden && hostOption(picked.id, picked.name)}
                  {hostsLoading ? (
                    <p className="p-2.5 text-caption text-fg-subtle">{t('common:status.loading')}</p>
                  ) : hosts.length === 0 && hostSearch ? (
                    <p className="p-2.5 text-caption text-fg-subtle">{t('proxyHost:list.noResults')}</p>
                  ) : (
                    hosts.map((host) => hostOption(host.id, host.domain_names[0]))
                  )}
                </div>
                {(hostsData?.total ?? 0) > HOST_PICKER_SIZE && (
                  <p className="text-caption text-fg-subtle">
                    {t('common:pagination.showing', { from: 1, to: HOST_PICKER_SIZE, total: hostsData?.total ?? 0 })}
                  </p>
                )}
              </div>
            )}
          </Field>
          <Field
            label={
              <span className="inline-flex items-center">
                {t('bannedIp.modal.reasonLabel')}
                <HelpTip contentKey="help.bannedIp.reason" ns="waf" />
              </span>
            }
            error={reasonError}
          >
            <Input
              ref={reasonRef}
              type="text"
              value={newBan.reason}
              onChange={(e) => onChange({ ...newBan, reason: e.target.value })}
              placeholder={t('bannedIp.modal.reasonPlaceholder')}
            />
          </Field>
          <Field
            label={
              <span className="inline-flex items-center">
                {t('bannedIp.modal.durationLabel')}
                <HelpTip contentKey="help.bannedIp.duration" ns="waf" />
              </span>
            }
          >
            <Select
              value={newBan.ban_time}
              onChange={(e) => onChange({ ...newBan, ban_time: parseInt(e.target.value) })}
            >
              {BAN_DURATIONS.map((d) => (
                <option key={d.key} value={d.seconds}>
                  {t(`bannedIp.durations.${d.key}`)}
                </option>
              ))}
            </Select>
          </Field>
          {error && !fieldRefused && (
            <Notice tone="danger" role="alert">
              <p className="font-semibold">{t('bannedIp.messages.saveFailed')}</p>
              {error.message && <p className="mt-0.5 text-caption break-all">{error.message}</p>}
            </Notice>
          )}
        </ModalBody>
        <ModalFooter>
          <Button onClick={onClose}>{t('bannedIp.actions.cancel')}</Button>
          <Button type="submit" variant="primary" loading={isPending}>
            {t('bannedIp.actions.ban')}
          </Button>
        </ModalFooter>
      </form>
    </ModalShell>
  )
}
