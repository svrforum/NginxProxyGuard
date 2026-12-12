import { ReactNode, useEffect, useState } from 'react';
import { useEscapeKey } from '../../hooks/useEscapeKey';
import { useDialogFocus } from '../../hooks/useDialogFocus';

interface ModalShellProps {
  /** Whether the modal is open. Drives enter/leave animation. */
  isOpen: boolean;
  /** Called on ESC, backdrop click, or close button. */
  onClose: () => void;
  /** Panel inner content (header/body/footer). Do NOT wrap in another overlay/panel. */
  children: ReactNode;
  /**
   * Extra classes for the panel — primarily width (e.g. "max-w-2xl").
   * Base panel already provides bg/rounded/shadow/border/animation; pass the
   * max-width here since the base intentionally omits it to avoid conflicts.
   * For the inner regions use ModalHeader / ModalTabs / ModalBody / ModalFooter
   * from components/ui.
   */
  panelClassName?: string;
  /** Close when the backdrop (outside the panel) is clicked. Default true. */
  closeOnBackdrop?: boolean;
  /** Accessible name for the dialog (use when there is no visible title element). */
  ariaLabel?: string;
  /** id of the visible heading element that labels the dialog. */
  labelledById?: string;
  /**
   * Scroll the BODY instead of the whole panel, so a header and footer supplied
   * by the caller stay pinned. Use for long forms: with panel scrolling, a form
   * two or three screens tall pushes its own title off the top and buries Save
   * at the very bottom, so saving a one-field edit means scrolling past
   * everything else first.
   *
   * The caller then owns the three regions — `shrink-0` header, `min-h-0
   * flex-1 overflow-y-auto` body, `shrink-0` footer — because only the caller
   * knows which of its children is which. Default false keeps every existing
   * modal exactly as it was.
   */
  bodyScroll?: boolean;
}

const LEAVE_MS = 200;

/**
 * Shared modal wrapper: standardizes the overlay + panel, ESC handling,
 * backdrop-click close, dialog semantics, and a fade+scale enter/leave
 * animation across the whole app. Honors prefers-reduced-motion.
 *
 * Migration: replace the old `<div overlay><div panel>…</div></div>` markup
 * with `<ModalShell isOpen onClose panelClassName="max-w-2xl">…</ModalShell>`,
 * passing only the panel's INNER content as children.
 */
export function ModalShell({
  isOpen,
  onClose,
  children,
  panelClassName = 'max-w-lg',
  closeOnBackdrop = true,
  ariaLabel,
  labelledById,
  bodyScroll = false,
}: ModalShellProps) {
  // `mounted` keeps the node in the DOM during the leave animation;
  // `visible` toggles the enter/leave transition classes one frame later.
  const [mounted, setMounted] = useState(isOpen);
  const [visible, setVisible] = useState(false);

  useEffect(() => {
    if (isOpen) {
      setMounted(true);
      const id = requestAnimationFrame(() => setVisible(true));
      return () => cancelAnimationFrame(id);
    }
    setVisible(false);
    const timer = setTimeout(() => setMounted(false), LEAVE_MS);
    return () => clearTimeout(timer);
  }, [isOpen]);

  useEscapeKey(onClose, isOpen);
  // Focus moves into the panel, Tab stays inside it, and closing hands focus
  // back to whatever opened the dialog.
  const { panelRef, onKeyDown } = useDialogFocus(isOpen && mounted);

  if (!mounted) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={ariaLabel}
      aria-labelledby={labelledById}
      onMouseDown={(e) => {
        if (closeOnBackdrop && e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-scrim"
    >
      <div
        ref={panelRef}
        tabIndex={-1}
        onKeyDown={onKeyDown}
        onMouseDown={(e) => e.stopPropagation()}
        // `surface`: controls inside use their in-surface shades. The
        // transparent border keeps an outline in forced-colours mode.
        className={`surface m-4 w-full outline-none ${panelClassName} max-h-[90dvh] ${
          bodyScroll ? 'flex flex-col overflow-hidden' : 'overflow-y-auto'
        } rounded-modal border border-transparent bg-surface shadow-modal transition-[scale,opacity] duration-200 ease-out will-change-[scale,opacity] motion-reduce:transition-none motion-reduce:scale-100 ${
          visible ? 'scale-100 opacity-100' : 'scale-95 opacity-0'
        }`}
      >
        {children}
      </div>
    </div>
  );
}

export default ModalShell;
