import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import type { URIMatchType } from '../../types/security'
import { Button, Chip, Field, Input, Select } from '../ui'

export interface RuleTemplate {
  pattern: string
  matchType: URIMatchType
  description: string
}

interface RuleFormProps {
  pattern: string
  onPatternChange: (v: string) => void
  matchType: URIMatchType
  onMatchTypeChange: (v: URIMatchType) => void
  description: string
  onDescriptionChange: (v: string) => void
  onAdd: () => void
  isPending?: boolean
  templates: RuleTemplate[]
  /** Extra options under the fields, such as "apply to all hosts". */
  children?: ReactNode
}

/** The inline "add rule" form of the global tab and of a host's dialog. */
export function RuleForm({
  pattern,
  onPatternChange,
  matchType,
  onMatchTypeChange,
  description,
  onDescriptionChange,
  onAdd,
  isPending = false,
  templates,
  children,
}: RuleFormProps) {
  const { t } = useTranslation('waf')
  const canAdd = pattern.trim() !== '' && !isPending

  return (
    <div data-testid="uri-rule-form" className="flex flex-col gap-3 rounded-control bg-well p-4">
      <div className="grid gap-3 sm:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
        <Field label={t('uriBlock.modal.pattern')}>
          <Input
            type="text"
            value={pattern}
            onChange={(e) => onPatternChange(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && canAdd) {
                e.preventDefault()
                onAdd()
              }
            }}
            placeholder={t('uriBlock.modal.patternPlaceholder')}
            className="font-mono"
          />
        </Field>
        <Field label={t('uriBlock.modal.matchType')} hint={t(`uriBlock.modal.matchTypeHelp.${matchType}`)}>
          <Select value={matchType} onChange={(e) => onMatchTypeChange(e.target.value as URIMatchType)}>
            <option value="prefix">{t('uriBlock.matchTypes.prefix')}</option>
            <option value="exact">{t('uriBlock.matchTypes.exact')}</option>
            <option value="regex">{t('uriBlock.matchTypes.regex')}</option>
          </Select>
        </Field>
      </div>
      <div className="flex flex-wrap items-end gap-3">
        <Field label={t('uriBlock.modal.description')} className="min-w-48 flex-1">
          <Input
            type="text"
            value={description}
            onChange={(e) => onDescriptionChange(e.target.value)}
            placeholder={t('uriBlock.modal.descriptionPlaceholder')}
          />
        </Field>
        <Button onClick={onAdd} disabled={!canAdd} loading={isPending}>
          {t('uriBlock.modal.addButton')}
        </Button>
      </div>
      {children}
      <div className="flex flex-wrap items-center gap-2 border-t border-subtle pt-3">
        <span className="text-caption text-fg-subtle">{t('uriBlock.modal.quickTemplates')}</span>
        {templates.map((tpl) => (
          <Chip
            key={tpl.pattern}
            className="h-7 font-mono"
            title={tpl.description}
            onClick={() => {
              onPatternChange(tpl.pattern)
              onMatchTypeChange(tpl.matchType)
              onDescriptionChange(tpl.description)
            }}
          >
            {tpl.pattern}
          </Chip>
        ))}
      </div>
    </div>
  )
}
