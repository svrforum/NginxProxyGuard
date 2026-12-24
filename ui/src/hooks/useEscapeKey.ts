import { useEffect, useRef } from 'react';

// Everything that closes on Escape and is open now, the last one on top.
const open: object[] = [];

/**
 * Closes a dialog on Escape. With several open, one inside or over the other,
 * the key belongs to the one that was opened last.
 */
export function useEscapeKey(onEscape: () => void, enabled: boolean = true) {
  const latest = useRef(onEscape);
  useEffect(() => {
    latest.current = onEscape;
  });

  useEffect(() => {
    if (!enabled) return;
    const self = {};
    open.push(self);

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key !== 'Escape' || open[open.length - 1] !== self) return;
      event.preventDefault();
      latest.current();
    };

    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('keydown', handleKeyDown);
      open.splice(open.indexOf(self), 1);
    };
  }, [enabled]);
}
