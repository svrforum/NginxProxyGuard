import { useTranslation } from 'react-i18next'
import { useLanguage } from '../i18n/hooks/useLanguage'
import type { SupportedLanguage } from '../i18n'
import { SegmentedControl, Select } from './ui'

interface LanguageSwitcherProps {
  /**
   * `dropdown`: compact select (login, initial setup, sidebar).
   * `select`: full-width select. `buttons`: one segment per language.
   */
  variant?: 'dropdown' | 'buttons' | 'select'
  className?: string
  /** id for the select, when a visible <label htmlFor> names it. Without one it gets aria-label. */
  id?: string
}

export function LanguageSwitcher({ variant = 'select', className = '', id }: LanguageSwitcherProps) {
  const { currentLanguage, changeLanguage, isChanging, supportedLanguages, languageNames } = useLanguage()
  const { t } = useTranslation('common')

  if (variant === 'buttons') {
    return (
      <SegmentedControl
        aria-label={t('labels.language')}
        className={className}
        value={currentLanguage}
        onChange={(lang) => changeLanguage(lang)}
        disabled={isChanging}
        options={supportedLanguages.map((lang) => ({ value: lang, label: languageNames[lang] }))}
      />
    )
  }

  const select = (
    <Select
      id={id}
      aria-label={id ? undefined : t('labels.language')}
      size={variant === 'dropdown' ? 'sm' : 'md'}
      value={currentLanguage}
      onChange={(e) => changeLanguage(e.target.value as SupportedLanguage)}
      disabled={isChanging}
    >
      {supportedLanguages.map((lang) => (
        <option key={lang} value={lang}>
          {languageNames[lang]}
        </option>
      ))}
    </Select>
  )
  // The select fills its box; the caller sizes the box (e.g. "w-32").
  return <div className={className}>{select}</div>
}
