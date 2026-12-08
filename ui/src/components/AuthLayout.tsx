import type { ReactNode } from 'react'
import { BrandMark, Card } from './ui'

interface AuthLayoutProps {
  /** Page heading. Defaults to the product name (the login page's h1). */
  title?: ReactNode
  subtitle?: ReactNode
  /** Under the card: the language select, a note. */
  footer?: ReactNode
  children: ReactNode
}

/**
 * Frame of the screens shown before the app: logo, heading, one card on the
 * page background, and a footer line. Follows the saved theme.
 */
export function AuthLayout({ title = 'Nginx Proxy Guard', subtitle, footer, children }: AuthLayoutProps) {
  return (
    <div className="flex min-h-dvh items-center justify-center bg-page px-4 py-10">
      <div className="flex w-full max-w-[420px] flex-col gap-6">
        <div className="flex flex-col items-center gap-3 text-center">
          <BrandMark size={56} alt="" />
          <div>
            <h1 className="text-title-1 text-balance text-fg">{title}</h1>
            {subtitle && <p className="mt-1.5 text-pretty text-fg-muted">{subtitle}</p>}
          </div>
        </div>
        <Card padding="none" className="flex flex-col gap-5 p-6 sm:p-8">{children}</Card>
        {footer && <div className="flex flex-wrap items-center justify-center gap-3 text-caption text-fg-subtle">{footer}</div>}
      </div>
    </div>
  )
}
