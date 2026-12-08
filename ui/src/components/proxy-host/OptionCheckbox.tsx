import type { ReactNode } from 'react'
import { Checkbox } from '../ui'

interface OptionCheckboxProps {
  id: string
  checked: boolean
  disabled?: boolean
  onChange: (checked: boolean) => void
  title: ReactNode
  /** One line under the title, tied to the box with aria-describedby. */
  description?: ReactNode
  /** Extra content after the title (a HelpTip, a badge). */
  titleExtra?: ReactNode
}

/**
 * A setting saved with the form: checkbox, bold title, description under it.
 * Greys its text whenever the box is disabled — by its own prop or by the
 * read-only fieldset around the form.
 */
export function OptionCheckbox({ id, checked, disabled, onChange, title, description, titleExtra }: OptionCheckboxProps) {
  return (
    <div className="flex min-w-0 items-start gap-3 [&:has(input:disabled)_label]:cursor-not-allowed [&:has(input:disabled)_label]:text-fg-disabled">
      <Checkbox
        id={id}
        checked={checked}
        disabled={disabled}
        onChange={(e) => onChange(e.target.checked)}
        aria-describedby={description ? `${id}-desc` : undefined}
        className="mt-px"
      />
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-x-1.5">
          <label htmlFor={id} className="cursor-pointer text-sm leading-5 font-semibold text-fg">
            {title}
          </label>
          {titleExtra}
        </div>
        {description && (
          <p id={`${id}-desc`} className="mt-0.5 text-caption text-fg-subtle">
            {description}
          </p>
        )}
      </div>
    </div>
  )
}
