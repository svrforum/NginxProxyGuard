import { useEffect, useRef, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { cx } from './cx';
import { IconButton } from './IconButton';
import { IconCheckCircle, IconX } from './icons';

export interface ToastProps {
  /** What happened, in one sentence. */
  children: ReactNode;
  /** Changes for every new message (the same sentence can come twice); restarts the timer. */
  id: string | number;
  /** Called on the close button and when the time is up. Keep it stable (useCallback). */
  onDismiss: () => void;
  /** Name of the close button, in the caller's language. */
  dismissLabel: string;
  /** How long it stays while nobody points at it or has focus in it. */
  duration?: number;
  'data-testid'?: string;
}

/**
 * Success feedback that stays in sight whatever the page scrolls to: fixed at
 * the bottom centre on phones and the bottom right from `lg` up, above the page
 * and its top bar (z-30), below the drawer (z-40) and dialogs (z-50), so it
 * never covers a dialog's footer. It goes after `duration`, but not while
 * hovered or focused.
 *
 * It is not a live region: the caller keeps one polite `role="status"` line
 * with the same sentence, so a screen reader hears it once.
 */
export function Toast({ children, id, onDismiss, dismissLabel, duration = 5000, ...rest }: ToastProps) {
  const [held, setHeld] = useState(false);
  // Where focus was before it came into the toast, so closing from the
  // keyboard hands it back instead of dropping it on the page body.
  const returnTo = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (held) return;
    const timer = setTimeout(onDismiss, duration);
    return () => clearTimeout(timer);
  }, [id, held, duration, onDismiss]);

  const dismissAndReturnFocus = () => {
    const back = returnTo.current;
    onDismiss();
    if (back?.isConnected) back.focus();
  };

  return createPortal(
    <div
      {...rest}
      onMouseEnter={() => setHeld(true)}
      onMouseLeave={() => setHeld(false)}
      onFocus={(e) => {
        if (!e.currentTarget.contains(e.relatedTarget as Node | null) && e.relatedTarget instanceof HTMLElement) {
          returnTo.current = e.relatedTarget;
        }
        setHeld(true);
      }}
      onBlur={(e) => {
        if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setHeld(false);
      }}
      className={cx(
        'fixed inset-x-3 bottom-[max(0.75rem,env(safe-area-inset-bottom))] z-[35] mx-auto flex max-w-md items-center gap-2.5',
        'rounded-control border border-subtle bg-raised py-1.5 ps-3.5 pe-1.5 text-sm leading-normal text-fg shadow-raised',
        'lg:inset-x-auto lg:end-6 lg:bottom-6 lg:mx-0',
        // Slides in a little; with reduced motion it just appears.
        'motion-safe:transition-[opacity,translate] motion-safe:duration-200 motion-safe:ease-out',
        'motion-safe:starting:translate-y-2 motion-safe:starting:opacity-0',
      )}
    >
      <span aria-hidden="true" className="inline-flex shrink-0 text-success [&>svg]:size-[18px]">
        <IconCheckCircle />
      </span>
      <p className="min-w-0 flex-1 py-1 break-words">{children}</p>
      <IconButton variant="ghost" size="sm" icon={<IconX />} aria-label={dismissLabel} title={dismissLabel} onClick={dismissAndReturnFocus} />
    </div>,
    document.body,
  );
}
