import { useId, useState } from 'react'
import type { URIBlockState } from '../../types'
import type { URIBlockRule, URIMatchType } from '../../../../types/security'
import { useTranslation } from 'react-i18next'
import { HelpTip } from '../../../common/HelpTip'
import { Badge, Button, Checkbox, Chip, Field, IconButton, IconX, Input, Section, Select, Switch, Textarea } from '../../../ui'
import { OptionCheckbox } from '../../OptionCheckbox'

interface URIBlockSettingsProps {
  uriBlockData: URIBlockState
  setURIBlockData: React.Dispatch<React.SetStateAction<URIBlockState>>
}

// Quick add patterns
const QUICK_PATTERNS = [
  { pattern: '/wp-admin', match_type: 'prefix' as URIMatchType, description: 'WordPress Admin' },
  { pattern: '/wp-login.php', match_type: 'exact' as URIMatchType, description: 'WordPress Login' },
  { pattern: '/xmlrpc.php', match_type: 'exact' as URIMatchType, description: 'WordPress XML-RPC' },
  { pattern: '/.env', match_type: 'exact' as URIMatchType, description: 'Environment File' },
  { pattern: '/.git', match_type: 'prefix' as URIMatchType, description: 'Git Directory' },
  { pattern: '/phpmyadmin', match_type: 'prefix' as URIMatchType, description: 'phpMyAdmin' },
]

export function URIBlockSettings({ uriBlockData, setURIBlockData }: URIBlockSettingsProps) {
  const { t } = useTranslation('proxyHost')
  const fid = useId()
  const [newPattern, setNewPattern] = useState('')
  const [newMatchType, setNewMatchType] = useState<URIMatchType>('prefix')
  const [newDescription, setNewDescription] = useState('')
  const [exceptionIPsInput, setExceptionIPsInput] = useState(
    (uriBlockData.exception_ips || []).join('\n')
  )

  const addRule = () => {
    if (!newPattern.trim()) return

    const newRule: URIBlockRule = {
      id: crypto.randomUUID(),
      pattern: newPattern.trim(),
      match_type: newMatchType,
      description: newDescription.trim() || undefined,
      enabled: true,
    }

    setURIBlockData((prev) => ({
      ...prev,
      rules: [...(prev.rules || []), newRule],
    }))

    setNewPattern('')
    setNewDescription('')
  }

  const removeRule = (ruleId: string) => {
    setURIBlockData((prev) => ({
      ...prev,
      rules: (prev.rules || []).filter((r) => r.id !== ruleId),
    }))
  }

  const toggleRule = (ruleId: string) => {
    setURIBlockData((prev) => ({
      ...prev,
      rules: (prev.rules || []).map((r) =>
        r.id === ruleId ? { ...r, enabled: !r.enabled } : r
      ),
    }))
  }

  const addQuickPattern = (pattern: string, matchType: URIMatchType, description: string) => {
    // Check if already exists
    const exists = (uriBlockData.rules || []).some(
      (r) => r.pattern === pattern && r.match_type === matchType
    )
    if (exists) return

    const newRule: URIBlockRule = {
      id: crypto.randomUUID(),
      pattern,
      match_type: matchType,
      description,
      enabled: true,
    }

    setURIBlockData((prev) => ({
      ...prev,
      rules: [...(prev.rules || []), newRule],
    }))
  }

  const updateExceptionIPs = (value: string) => {
    setExceptionIPsInput(value)
    const ips = value
      .split('\n')
      .map((ip) => ip.trim())
      .filter((ip) => ip)
    setURIBlockData((prev) => ({
      ...prev,
      exception_ips: ips,
    }))
  }

  const getMatchTypeLabel = (matchType: URIMatchType) => {
    switch (matchType) {
      case 'exact':
        return t('form.security.uriBlock.matchTypes.exact')
      case 'prefix':
        return t('form.security.uriBlock.matchTypes.prefix')
      case 'regex':
        return t('form.security.uriBlock.matchTypes.regex')
      default:
        return matchType
    }
  }

  return (
    <Section
      title={
        <span className="inline-flex items-center">
          {t('form.security.uriBlock.title')}
          <HelpTip contentKey="help.security.uriBlock" />
        </span>
      }
      description={t('form.security.uriBlock.description')}
      action={
        <Switch
          checked={uriBlockData.enabled}
          aria-label={t('form.security.uriBlock.title')}
          onChange={(enabled) => setURIBlockData((prev) => ({ ...prev, enabled }))}
        />
      }
    >
      {uriBlockData.enabled && (
        <>
          {/* Quick add buttons */}
          <div className="flex flex-col gap-1.5">
            <span className="text-label text-fg-muted">{t('form.security.uriBlock.quickAdd')}</span>
            <div className="flex flex-wrap gap-1.5">
              {QUICK_PATTERNS.map((qp) => {
                const exists = (uriBlockData.rules || []).some(
                  (r) => r.pattern === qp.pattern && r.match_type === qp.match_type
                )
                return (
                  <Chip
                    key={qp.pattern}
                    disabled={exists}
                    onClick={() => addQuickPattern(qp.pattern, qp.match_type, qp.description)}
                  >
                    {qp.description}
                  </Chip>
                )
              })}
            </div>
          </div>

          {/* Add new rule */}
          <div className="flex flex-col gap-2 rounded-control bg-well p-3.5">
            <label htmlFor={`${fid}-new-pattern`} className="text-label text-fg-muted">
              {t('form.security.uriBlock.addRule')}
            </label>
            <div className="flex gap-2">
              <Input
                id={`${fid}-new-pattern`}
                type="text"
                value={newPattern}
                onChange={(e) => setNewPattern(e.target.value)}
                placeholder={t('form.security.uriBlock.patternPlaceholder')}
                className="flex-1 font-mono"
              />
              <Select
                value={newMatchType}
                aria-label={t('form.security.uriBlock.matchType')}
                onChange={(e) => setNewMatchType(e.target.value as URIMatchType)}
                className="w-auto"
              >
                <option value="exact">{t('form.security.uriBlock.matchTypes.exact')}</option>
                <option value="prefix">{t('form.security.uriBlock.matchTypes.prefix')}</option>
                <option value="regex">{t('form.security.uriBlock.matchTypes.regex')}</option>
              </Select>
            </div>
            <div className="flex gap-2">
              <Input
                type="text"
                value={newDescription}
                onChange={(e) => setNewDescription(e.target.value)}
                placeholder={t('form.security.uriBlock.descriptionPlaceholder')}
                className="flex-1"
              />
              <Button variant="primary" onClick={addRule} disabled={!newPattern.trim()}>
                {t('form.security.uriBlock.add')}
              </Button>
            </div>
          </div>

          {/* Rules list */}
          {(uriBlockData.rules || []).length > 0 && (
            <div className="flex flex-col gap-1.5">
              <span className="text-label text-fg-muted">
                {t('form.security.uriBlock.rules')} ({(uriBlockData.rules || []).length})
              </span>
              <ul className="max-h-48 space-y-2 overflow-y-auto">
                {(uriBlockData.rules || []).map((rule) => (
                  <li
                    key={rule.id}
                    className={`flex items-center justify-between gap-3 rounded-control border border-subtle p-2.5 ${rule.enabled ? '' : 'opacity-60'}`}
                  >
                    <Checkbox
                      checked={rule.enabled}
                      onChange={() => toggleRule(rule.id)}
                      className="min-w-0 flex-1"
                      label={
                        <span className="block min-w-0">
                          <span className="flex items-center gap-2">
                            <code className="truncate font-mono text-sm text-fg">{rule.pattern}</code>
                            <Badge>{getMatchTypeLabel(rule.match_type)}</Badge>
                          </span>
                          {rule.description && (
                            <span className="block truncate text-caption text-fg-subtle">{rule.description}</span>
                          )}
                        </span>
                      }
                    />
                    <IconButton
                      variant="ghost"
                      size="sm"
                      icon={<IconX />}
                      onClick={() => removeRule(rule.id)}
                      aria-label={t('common:buttons.remove')}
                      title={t('common:buttons.remove')}
                    />
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* Exception IPs */}
          <Field label={t('form.security.uriBlock.exceptionIPs')}>
            <Textarea
              value={exceptionIPsInput}
              onChange={(e) => updateExceptionIPs(e.target.value)}
              placeholder={t('form.security.uriBlock.exceptionIPsPlaceholder')}
              rows={3}
              spellCheck={false}
              className="font-mono"
            />
          </Field>

          {/* Allow private IPs */}
          <OptionCheckbox
            id={`${fid}-private`}
            checked={uriBlockData.allow_private_ips ?? true}
            onChange={(checked) => setURIBlockData((prev) => ({ ...prev, allow_private_ips: checked }))}
            title={t('form.security.uriBlock.allowPrivateIPs')}
            description={t('form.security.uriBlock.allowPrivateIPsDescription')}
          />
        </>
      )}
    </Section>
  )
}
