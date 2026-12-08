import { useId, type ReactNode } from 'react'
import { Checkbox } from '../ui'

/** A checkbox with an explanation under it that its input points to. */
export function CheckRow({
  testId,
  checked,
  disabled,
  onChange,
  label,
  note,
}: {
  testId: string
  checked: boolean
  disabled?: boolean
  onChange: (v: boolean) => void
  label: string
  note?: ReactNode
}) {
  const noteId = useId()
  return (
    <div className="flex flex-col gap-1">
      <Checkbox
        data-testid={testId}
        checked={checked}
        disabled={disabled}
        onChange={(e) => onChange(e.target.checked)}
        aria-describedby={note ? noteId : undefined}
        label={<span className="text-body font-medium">{label}</span>}
      />
      {note && (
        <p id={noteId} className="ps-[30px] text-caption text-fg-muted">
          {note}
        </p>
      )}
    </div>
  )
}
