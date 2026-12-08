import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Button, IconX, Input } from '../ui'

interface ExceptionIPListProps {
  ips: string[]
  onAdd: (ip: string) => void
  onRemove: (ip: string) => void
  disabled?: boolean
}

/** Addresses that bypass URI blocking: a field to add one, and the list as removable chips. */
export function ExceptionIPList({ ips, onAdd, onRemove, disabled = false }: ExceptionIPListProps) {
  const { t } = useTranslation(['waf', 'common'])
  const [draft, setDraft] = useState('')
  const add = () => {
    const ip = draft.trim()
    if (!ip) return
    onAdd(ip)
    setDraft('')
  }

  return (
    <div className="flex flex-col gap-3">
      <div className="flex gap-2">
        <Input
          type="text"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') {
              e.preventDefault()
              add()
            }
          }}
          aria-label={t('uriBlock.exceptionIPs')}
          placeholder="192.168.1.100"
          className="font-mono"
          disabled={disabled}
        />
        <Button onClick={add} disabled={disabled || !draft.trim()}>
          {t('common:buttons.add')}
        </Button>
      </div>
      {ips.length === 0 ? (
        <p className="text-sm text-fg-subtle">{t('uriBlock.hostModal.noExceptionIPs')}</p>
      ) : (
        <ul className="flex flex-wrap gap-2">
          {ips.map((ip) => (
            <li
              key={ip}
              className="inline-flex h-7 items-center gap-1 rounded-badge bg-chip ps-2.5 pe-1 font-mono text-[0.8125rem] text-fg"
            >
              {ip}
              <button
                type="button"
                onClick={() => onRemove(ip)}
                disabled={disabled}
                aria-label={`${t('common:buttons.remove')} ${ip}`}
                title={t('common:buttons.remove')}
                className="grid size-6 place-items-center rounded-full text-fg-subtle transition-[background-color,color] duration-150 ease-out enabled:hover:bg-control-hover enabled:hover:text-fg disabled:cursor-not-allowed"
              >
                <IconX size={14} />
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}
