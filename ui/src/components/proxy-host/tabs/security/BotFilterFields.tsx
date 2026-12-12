import { useId } from 'react'
import type { CreateBotFilterRequest } from '../../../../types/security'
import { useTranslation } from 'react-i18next'
import { describeAllowedAgentIssue, parseAllowedAgents } from './allowedAgents'
import { Field, Textarea } from '../../../ui'
import { OptionCheckbox } from '../../OptionCheckbox'

/**
 * The bot-filter option fields (block toggles + custom agent lists), shared by
 * the per-host BotFilterSettings (override mode) and the GlobalBotFilterManager.
 * Feature-agnostic to the enable/inherit wrapper — the parent decides when to
 * render it. Generic over any state extending CreateBotFilterRequest so both
 * BotFilterState and the global manager's local state can drive it.
 */
interface BotFilterFieldsProps<T extends CreateBotFilterRequest> {
  data: T
  setData: React.Dispatch<React.SetStateAction<T>>
}

export function BotFilterFields<T extends CreateBotFilterRequest>({
  data,
  setData,
}: BotFilterFieldsProps<T>) {
  const { t } = useTranslation('proxyHost')
  const fid = useId()
  // Spell out what each allowed-agent line does once a line names paths (or
  // tries to); a plain list keeps looking exactly as it always did.
  const allowedLines = parseAllowedAgents(data.custom_allowed_agents || '')
  const showAllowedPreview = allowedLines.some((l) => l.kind !== 'site')

  const options: Array<{ key: 'block_bad_bots' | 'block_ai_bots' | 'allow_search_engines' | 'block_suspicious_clients'; title: string; description: string }> = [
    { key: 'block_bad_bots', title: t('form.security.botFilter.blockBadBots'), description: t('form.security.botFilter.blockBadBotsDescription') },
    { key: 'block_ai_bots', title: t('form.security.botFilter.blockAiBots'), description: t('form.security.botFilter.blockAiBotsDescription') },
    { key: 'allow_search_engines', title: t('form.security.botFilter.allowSearchEngines'), description: t('form.security.botFilter.allowSearchEnginesDescription') },
    { key: 'block_suspicious_clients', title: t('form.security.botFilter.blockSuspicious'), description: t('form.security.botFilter.blockSuspiciousDescription') },
  ]

  return (
    <div className="flex flex-col gap-4">
      {/* Quick options */}
      <div className="grid gap-x-7 gap-y-3.5 sm:grid-cols-2">
        {options.map((o) => (
          <OptionCheckbox
            key={o.key}
            id={`${fid}-${o.key}`}
            checked={data[o.key] ?? false}
            onChange={(checked) => setData((prev) => ({ ...prev, [o.key]: checked }))}
            title={o.title}
            description={o.description}
          />
        ))}
      </div>

      {/* Custom blocked agents */}
      <Field label={t('form.security.botFilter.customBlocked')}>
        <Textarea
          value={data.custom_blocked_agents || ''}
          onChange={(e) => setData((prev) => ({ ...prev, custom_blocked_agents: e.target.value }))}
          placeholder={t('form.security.botFilter.customBlockedPlaceholder')}
          rows={3}
          spellCheck={false}
          className="font-mono"
        />
      </Field>

      {/* Custom allowed agents */}
      <div className="flex min-w-0 flex-col gap-1.5">
        <label htmlFor={`${fid}-custom-allowed`} className="text-label text-fg-muted">
          {t('form.security.botFilter.customAllowed')}
        </label>
        <p id={`${fid}-custom-allowed-desc`} className="text-caption text-fg-subtle">
          {t('form.security.botFilter.customAllowedDescription')}
        </p>
        <Textarea
          id={`${fid}-custom-allowed`}
          value={data.custom_allowed_agents || ''}
          onChange={(e) => setData((prev) => ({ ...prev, custom_allowed_agents: e.target.value }))}
          placeholder={t('form.security.botFilter.customAllowedPlaceholder')}
          rows={3}
          spellCheck={false}
          aria-describedby={`${fid}-custom-allowed-desc ${fid}-custom-allowed-hint`}
          className="font-mono"
        />
        <p id={`${fid}-custom-allowed-hint`} className="text-caption text-fg-subtle">
          {t('form.security.botFilter.customAllowedScopeHint')}
        </p>
        {showAllowedPreview && (
          <ul className="space-y-0.5 text-caption">
            {allowedLines.map((l) => (
              <li key={l.line} className={l.kind === 'invalid' ? 'text-danger' : 'text-fg-muted'}>
                <span className="font-mono break-all">{l.kind === 'invalid' ? l.text : l.agent}</span>
                {' — '}
                {l.kind === 'site' && t('form.security.botFilter.allowedPreview.wholeSite')}
                {l.kind === 'scoped' && t('form.security.botFilter.allowedPreview.only', { paths: l.paths.join(', ') })}
                {l.issue && t('form.security.botFilter.allowedPreview.invalid', {
                  line: l.line,
                  reason: describeAllowedAgentIssue(l.issue, t),
                })}
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  )
}
