import { useId, useState, type FormEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { allowAddress, exceptionsKey, fetchExceptions } from '../../api/exceptions'
import { ApiError } from '../../api/client'
import { fetchProtection, protectionKey } from '../../api/protection'
import { usePermissions } from '../../hooks/usePermissions'
import { Button, ErrorBanner, Field, Input, ModalBody, ModalFooter, ModalHeader, ModalShell, RadioCard, Select } from '../ui'

interface AllowAddressDialogProps {
  onClose: () => void
  /** Filled in by the page the dialog is opened from. */
  address?: string
  hostId?: string
}

/** Lets an address in, and says first what it will skip and what still applies to it. */
export function AllowAddressDialog({ onClose, address: given = '', hostId: givenHost }: AllowAddressDialogProps) {
  const { t } = useTranslation(['exceptions', 'common'])
  const { can } = usePermissions()
  const queryClient = useQueryClient()
  const id = useId()
  const mayAll = can('settings:write')
  const mayOne = can('proxy:write')
  const [address, setAddress] = useState(given)
  const [where, setWhere] = useState<'all' | 'one'>(givenHost || !mayAll ? 'one' : 'all')
  const [hostId, setHostId] = useState(givenHost ?? '')
  const { data: overview } = useQuery({ queryKey: protectionKey, queryFn: fetchProtection, enabled: mayOne })
  const { data: list } = useQuery({ queryKey: exceptionsKey, queryFn: fetchExceptions })
  const hosts = (overview?.hosts ?? []).filter((h) => h.protection)

  // An address holds nothing but digits, dots, colons and a slash; what else is typed is a name.
  const isName = /[^\d.:/a-f\s]/i.test(address) || (/[a-z]/i.test(address) && !address.includes(':'))
  const group = `${where === 'all' ? 'trusted' : 'priority'}_${isName ? 'name' : 'ip'}`
  const skipsWAF = group === 'trusted_ip' && !!list?.trusted_skip_waf

  const allow = useMutation({
    mutationFn: () => allowAddress(address.trim(), where === 'one' ? hostId : undefined),
    onSettled: () => void queryClient.invalidateQueries({ queryKey: exceptionsKey }),
    onSuccess: () => {
      if (where === 'one') void queryClient.invalidateQueries({ queryKey: ['geoRestriction', hostId] })
      onClose()
    },
  })
  const invalid = allow.error instanceof ApiError && allow.error.code === 'address_invalid'
  const ready = !!address.trim() && (where === 'all' || !!hostId)
  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (ready && !allow.isPending) allow.mutate()
  }

  return (
    <ModalShell isOpen onClose={onClose} closeOnBackdrop={false} labelledById={`${id}title`} bodyScroll panelClassName="max-w-lg">
      <form onSubmit={submit} className="contents">
        <ModalHeader titleId={`${id}title`} title={t('dialog.title')} onClose={onClose} closeLabel={t('common:buttons.close')} />
        <ModalBody>
          <Field htmlFor={`${id}address`} label={t('dialog.address')} hint={t('dialog.addressHint')} error={invalid ? t('dialog.invalid') : undefined}>
            <Input
              id={`${id}address`}
              value={address}
              onChange={(e) => { setAddress(e.target.value); allow.reset() }}
              autoFocus
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              aria-invalid={invalid || undefined}
              className="font-mono"
            />
          </Field>
          <div role="radiogroup" aria-label={t('dialog.where')} className="grid gap-2 sm:grid-cols-2">
            <RadioCard name={`${id}where`} checked={where === 'all'} disabled={!mayAll} onChange={() => setWhere('all')} title={t('dialog.all')} description={mayAll ? undefined : t('dialog.needsSettings')} />
            <RadioCard name={`${id}where`} checked={where === 'one'} disabled={!mayOne} onChange={() => setWhere('one')} title={t('dialog.one')} />
          </div>
          {where === 'one' && (
            <Field htmlFor={`${id}host`} label={t('dialog.host')}>
              <Select id={`${id}host`} value={hostId} onChange={(e) => setHostId(e.target.value)}>
                <option value="">{t('dialog.pickHost')}</option>
                {hosts.map((h) => <option key={h.id} value={h.id}>{h.name}</option>)}
              </Select>
            </Field>
          )}
          <div aria-live="polite" className="surface flex flex-col gap-1 rounded-section bg-surface px-4 py-3 text-sm text-fg-muted">
            <p>{t(`group.${group}.skips`)}{skipsWAF && ` ${t('skipsToo')}`}</p>
            <p>{t(`group.${group}.${skipsWAF ? 'keepsNoWaf' : 'keeps'}`)}</p>
          </div>
          {allow.error && !invalid && <ErrorBanner title={t('dialog.failed')} detail={(allow.error as Error).message} />}
        </ModalBody>
        <ModalFooter>
          <Button onClick={onClose}>{t('common:buttons.cancel')}</Button>
          <Button type="submit" variant="primary" loading={allow.isPending} disabled={!ready}>{t('dialog.submit')}</Button>
        </ModalFooter>
      </form>
    </ModalShell>
  )
}
