import { ReactNode } from 'react';
import { buttonClasses } from '../ui/buttonStyles';

/**
 * Shared UI primitives for the refined entity-list design language
 * (cards, icon-button actions, status pills, icon empty states).
 * Used across Redirects, Certificates, Access Lists, WAF lists, etc. so the
 * whole app shares one consistent, scannable list aesthetic.
 */

type IconProps = { className?: string };
const ICON = 'h-4 w-4';

export function PencilIcon({ className = ICON }: IconProps) {
  return (
    <svg className={className} fill="none" stroke="currentColor" viewBox="0 0 24 24">
      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.75} d="M11 5H6a2 2 0 00-2 2v11a2 2 0 002 2h11a2 2 0 002-2v-5m-1.414-9.414a2 2 0 112.828 2.828L11.828 15H9v-2.828l8.586-8.586z" />
    </svg>
  );
}
export function TrashIcon({ className = ICON }: IconProps) {
  return (
    <svg className={className} fill="none" stroke="currentColor" viewBox="0 0 24 24">
      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.75} d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16" />
    </svg>
  );
}
export function PlusIcon({ className = ICON }: IconProps) {
  return (
    <svg className={className} fill="none" stroke="currentColor" viewBox="0 0 24 24">
      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.75} d="M12 4v16m8-8H4" />
    </svg>
  );
}
/** Chevron pointing right; rotate-90 when expanded for a disclosure. */
export function ChevronRightIcon({ className = ICON }: IconProps) {
  return (
    <svg className={className} fill="none" stroke="currentColor" viewBox="0 0 24 24">
      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.75} d="M9 5l7 7-7 7" />
    </svg>
  );
}
export function XIcon({ className = 'h-3 w-3' }: IconProps) {
  return (
    <svg className={className} fill="none" stroke="currentColor" viewBox="0 0 24 24">
      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.75} d="M6 18L18 6M6 6l12 12" />
    </svg>
  );
}
export function DownloadIcon({ className = ICON }: IconProps) {
  return (
    <svg className={className} fill="none" stroke="currentColor" viewBox="0 0 24 24">
      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.75} d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4" />
    </svg>
  );
}
export function RenewIcon({ className = ICON }: IconProps) {
  return (
    <svg className={className} fill="none" stroke="currentColor" viewBox="0 0 24 24">
      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.75} d="M4 4v5h.582m15.356 2A8.001 8.001 0 004.582 9m0 0H9m11 11v-5h-.581m0 0a8.003 8.003 0 01-15.357-2m15.357 2H15" />
    </svg>
  );
}
export function EyeIcon({ className = ICON }: IconProps) {
  return (
    <svg className={className} fill="none" stroke="currentColor" viewBox="0 0 24 24">
      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.75} d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" />
      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.75} d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z" />
    </svg>
  );
}

/** Orange-cloud indicator: DNS for this entry is served through the Cloudflare
 *  proxy. The label is passed in so each surface uses its own namespace. (#216, #220) */
export function CloudflareProxyBadge({ title }: { title: string }) {
  return (
    <span className="inline-flex items-center text-warning" title={title} aria-label={title}>
      <svg className="size-3.5 shrink-0" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
        <path d="M19.35 10.04A7.49 7.49 0 0 0 12 4C9.11 4 6.6 5.64 5.35 8.04A5.994 5.994 0 0 0 0 14c0 3.31 2.69 6 6 6h13c2.76 0 5-2.24 5-5 0-2.64-2.05-4.78-4.65-4.96z" />
      </svg>
    </span>
  );
}

interface IconButtonProps {
  onClick?: (e: React.MouseEvent) => void;
  title: string;
  disabled?: boolean;
  variant?: 'default' | 'danger';
  children: ReactNode;
}

/** Subtle, hover-tinted icon button for row actions. */
export function IconButton({ onClick, title, disabled, variant = 'default', children }: IconButtonProps) {
  const tint =
    variant === 'danger'
      ? 'enabled:hover:bg-danger-subtle enabled:hover:text-danger'
      : 'enabled:hover:bg-hover enabled:hover:text-fg';
  return (
    <button
      type="button"
      onClick={onClick}
      title={title}
      aria-label={title}
      disabled={disabled}
      className={`inline-grid size-9 place-items-center rounded-control-sm text-fg-subtle transition-[background-color,color] duration-150 ease-out disabled:cursor-not-allowed disabled:text-fg-disabled ${tint}`}
    >
      {children}
    </button>
  );
}

/** Primary create button. `disabled` + `title` are used to reflect a role that
 *  cannot write, so the affordance matches what the server will allow. (#222) */
export function AddButton({
  onClick,
  children,
  disabled,
  title,
}: {
  onClick: () => void;
  children: ReactNode;
  disabled?: boolean;
  title?: string;
}) {
  return (
    <button
      onClick={onClick}
      disabled={disabled}
      title={title}
      className={buttonClasses({ variant: 'primary', leading: true })}
    >
      <PlusIcon />
      {children}
    </button>
  );
}

/** Centered empty state: icon square + muted text in a dashed-border box. */
export function EmptyState({ icon, children }: { icon?: ReactNode; children: ReactNode }) {
  return (
    <div className="rounded-section border border-dashed border-subtle bg-well px-6 py-14 text-center">
      {icon && (
        <div className="mx-auto mb-3 flex size-11 items-center justify-center rounded-control bg-chip text-fg-subtle">
          {icon}
        </div>
      )}
      <p className="text-sm text-fg-muted">{children}</p>
    </div>
  );
}

/** Rounded status pill with a leading dot. */
export function StatusPill({ active, children }: { active: boolean; children?: ReactNode }) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-micro ${
        active ? 'bg-success-subtle text-success' : 'bg-chip text-fg-muted'
      }`}
    >
      <span aria-hidden="true" className="size-1.5 rounded-full bg-current" />
      {children}
    </span>
  );
}

/** Rounded entity card wrapper with consistent border/hover. */
export function EntityCard({ active, children }: { active?: boolean; children: ReactNode }) {
  return (
    <div
      className={`group rounded-section border bg-surface transition-[border-color,box-shadow] duration-150 ease-out ${
        active ? 'border-accent shadow-raised' : 'border-subtle hover:border-control'
      }`}
    >
      {children}
    </div>
  );
}
