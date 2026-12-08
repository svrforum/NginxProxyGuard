import { useId, type ReactNode } from 'react'
import { Checkbox, Section } from '../../ui'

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

/** Splits a guide step on the {{callback}} placeholder and renders the real URL
 *  inline as code, so the instruction and the value never drift apart. */
export function GuideLine({ line, callback, fallback }: { line: string; callback: string; fallback: string }) {
  const parts = line.split('{{callback}}')
  if (parts.length === 1) return <>{line}</>
  return (
    <>
      {parts.flatMap((part, i) =>
    i === 0
      ? [part]
      : [
          <code key={`cb-${i}`} className="mx-0.5 rounded-badge bg-surface px-1 py-0.5 font-mono text-caption [overflow-wrap:anywhere] text-fg">
            {callback || fallback}
          </code>,
          part,
        ],
      )}
    </>
  )
}

/** A numbered section. The form asks for twelve things; presenting them as three
 *  ordered steps is what turns a wall of inputs into a task. */
export function Step({ n, title, children }: { n: number; title: string; children: ReactNode }) {
  return (
    <Section
      title={
        <span className="flex items-center gap-2">
          <span className="inline-flex size-6 shrink-0 items-center justify-center rounded-full bg-accent text-caption font-bold text-on-accent">
            {n}
          </span>
          {title}
        </span>
      }
    >
      {children}
    </Section>
  )
}
