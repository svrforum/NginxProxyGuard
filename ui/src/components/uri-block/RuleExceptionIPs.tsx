import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Button, Textarea } from '../ui'

interface RuleExceptionIPsProps {
  ips: string[] | undefined
  /** Saves the rule's list. A rejection is shown under the field, which stays open. */
  onSave: (ips: string[]) => void | Promise<unknown>
  /** A role that may not change the rule: the list opens to be read, nothing is applied. */
  readOnly?: boolean
}

/**
 * A URI block rule's own exception IPs (#343): addresses only this rule lets
 * through. A button on the rule's row shows how many there are, and opens the
 * list below the row, one address or CIDR range per line. Place it in a
 * flex-wrap row: the open list takes a line of its own at the end of it.
 */
export function RuleExceptionIPs({ ips, onSave, readOnly = false }: RuleExceptionIPsProps) {
  const { t } = useTranslation(['waf', 'common'])
  const fieldId = useId()
  const list = ips ?? []
  const [draft, setDraft] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)

  const save = async () => {
    const next = (draft ?? '')
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean)
    setSaving(true)
    setError(null)
    try {
      await onSave(next)
      setDraft(null)
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setSaving(false)
    }
  }

  return (
    <>
      <Button
        size="sm"
        variant="ghost"
        aria-expanded={draft !== null}
        onClick={() => {
          setDraft(draft === null ? list.join('\n') : null)
          setError(null)
        }}
        // Read-only, an empty list has nothing to open.
        disabled={readOnly && list.length === 0}
        title={
          readOnly && list.length === 0
            ? t('common:noPermission')
            : list.length > 0
              ? list.join(', ')
              : t('uriBlock.ruleExceptions.title')
        }
        className={list.length > 0 ? 'text-fg' : 'text-fg-subtle'}
      >
        {list.length > 0
          ? t('uriBlock.ruleExceptions.count', { count: list.length })
          : t('uriBlock.ruleExceptions.add')}
      </Button>
      {draft !== null && (
        <div className="order-last flex w-full flex-col gap-2 pb-1">
          <label htmlFor={fieldId} className="text-label text-fg-muted">
            {t('uriBlock.ruleExceptions.label')}
          </label>
          <Textarea
            id={fieldId}
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            rows={3}
            readOnly={readOnly}
            placeholder={'203.0.113.5\n198.51.100.0/24'}
            className="font-mono"
            invalid={!!error}
          />
          <p className="text-caption text-fg-subtle">{t('uriBlock.ruleExceptions.help')}</p>
          {error && (
            <p role="alert" className="text-caption text-danger">
              {error}
            </p>
          )}
          <div className="flex justify-end gap-2">
            <Button
              size="sm"
              variant="ghost"
              onClick={() => {
                setDraft(null)
                setError(null)
              }}
              disabled={saving}
            >
              {t('common:buttons.cancel')}
            </Button>
            <Button
              size="sm"
              onClick={save}
              loading={saving}
              disabled={readOnly}
              title={readOnly ? t('common:noPermission') : undefined}
            >
              {t('common:buttons.apply')}
            </Button>
          </div>
        </div>
      )}
    </>
  )
}
