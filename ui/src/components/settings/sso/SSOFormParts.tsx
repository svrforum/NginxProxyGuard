import type { ReactNode } from 'react'
import { Section } from '../../ui'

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
