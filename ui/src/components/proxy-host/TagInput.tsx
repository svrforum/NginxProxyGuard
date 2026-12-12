import { useId, useState, type KeyboardEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { IconX, Input } from '../ui'

// Mirrors model.NormalizeTags on the server: the server stays the authority,
// this only keeps obviously-wrong input from round-tripping to a 400.
export const MAX_TAGS = 10
export const MAX_TAG_LENGTH = 32
const TAG_RE = /^[a-z0-9][a-z0-9._-]*$/

interface TagInputProps {
  value: string[]
  onChange: (tags: string[]) => void
  suggestions?: string[]
  disabled?: boolean
  /** Lets the section's <label htmlFor> point at the input. */
  id?: string
}

export function TagInput({ value, onChange, suggestions = [], disabled, id }: TagInputProps) {
  const { t } = useTranslation('proxyHost')
  const listId = useId()
  const [draft, setDraft] = useState('')
  const [error, setError] = useState<string | null>(null)

  const commit = () => {
    const tag = draft.trim().toLowerCase()
    if (!tag) return
    if (tag.length > MAX_TAG_LENGTH || !TAG_RE.test(tag)) {
      setError(t('form.basic.tagsInvalid'))
      return
    }
    if (value.includes(tag)) {
      setDraft('')
      return
    }
    if (value.length >= MAX_TAGS) {
      setError(t('form.basic.tagsMax', { max: MAX_TAGS }))
      return
    }
    onChange([...value, tag])
    setDraft('')
    setError(null)
  }

  const onKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter' || e.key === ',') {
      e.preventDefault()
      commit()
    } else if (e.key === 'Backspace' && draft === '' && value.length > 0) {
      onChange(value.slice(0, -1))
    }
  }

  const hintId = useId()
  const errorId = useId()

  return (
    <div className="flex flex-col gap-1.5">
      {value.length > 0 && (
        <div className="flex flex-wrap gap-1.5" data-testid="tag-chips">
          {value.map((tag) => (
            <span
              key={tag}
              className="inline-flex h-7 max-w-full items-center gap-1 rounded-full bg-chip ps-2.5 pe-1 text-[0.8125rem] font-medium text-fg-muted"
            >
              <span className="truncate">{tag}</span>
              {!disabled && (
                <button
                  type="button"
                  onClick={() => onChange(value.filter((v) => v !== tag))}
                  className="grid size-5 place-items-center rounded-full transition-[background-color] duration-150 ease-out hover:bg-control-hover"
                  aria-label={t('form.basic.tagRemove', { tag })}
                  title={t('form.basic.tagRemove', { tag })}
                >
                  <IconX size={12} strokeWidth={2.5} />
                </button>
              )}
            </span>
          ))}
        </div>
      )}
      <Input
        id={id}
        type="text"
        value={draft}
        disabled={disabled}
        list={listId}
        onChange={(e) => {
          setDraft(e.target.value)
          setError(null)
        }}
        onKeyDown={onKeyDown}
        onBlur={commit}
        placeholder={t('form.basic.tagsPlaceholder')}
        maxLength={MAX_TAG_LENGTH}
        data-testid="tag-input"
        invalid={!!error}
        aria-describedby={error ? `${hintId} ${errorId}` : hintId}
      />
      <datalist id={listId}>
        {suggestions
          .filter((s) => !value.includes(s))
          .map((s) => (
            <option key={s} value={s} />
          ))}
      </datalist>
      <p id={hintId} className="text-caption text-fg-subtle">
        {t('form.basic.tagsHelp', { max: MAX_TAGS })}
      </p>
      {error && (
        <p id={errorId} className="text-caption text-danger">
          {error}
        </p>
      )}
    </div>
  )
}
