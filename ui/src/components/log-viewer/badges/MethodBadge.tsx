import { useLayoutEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { useTranslation } from 'react-i18next';
import { IconAlert } from '../../ui';

interface MethodBadgeProps {
  method: string;
}

const KNOWN_METHODS = new Set(['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS']);
const RAW_PANEL_WIDTH = 288; // w-72

// Check if string contains control characters or non-printable bytes
function containsControlChars(str: string): boolean {
  // Match control characters (0x00-0x1F, 0x7F) or escape sequences like \x00.
  // no-control-regex is disabled deliberately: matching control characters is
  // the entire point here. A logged request method can contain them when the
  // request line was malformed, and this badge exists to make that visible
  // instead of rendering raw bytes into the page.
  // eslint-disable-next-line no-control-regex
  return /[\x00-\x1F\x7F]|\\x[0-9a-fA-F]{2}/.test(str);
}

// Truncate and sanitize for display
function sanitizeMethod(str: string, maxLen = 12): string {
  // Replace control characters with visible representation. Same reason as
  // above: this regex must match control characters to strip them.
  // eslint-disable-next-line no-control-regex
  const sanitized = str.replace(/[\x00-\x1F\x7F]/g, '·');
  if (sanitized.length > maxLen) {
    return sanitized.slice(0, maxLen) + '…';
  }
  return sanitized;
}

/** The HTTP method as plain mono text; a garbled request line gets a warning and its raw bytes on click. */
export function MethodBadge({ method }: MethodBadgeProps) {
  const { t } = useTranslation('logs');
  const [showRaw, setShowRaw] = useState(false);
  const buttonRef = useRef<HTMLButtonElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);
  const [panelPos, setPanelPos] = useState<{ top: number; left: number } | null>(null);

  // The table cell around the badge clips what overflows it, so the raw bytes
  // open on <body>, under the badge and inside the window. A press outside closes them.
  useLayoutEffect(() => {
    if (!showRaw) return;
    const place = () => {
      const rect = buttonRef.current?.getBoundingClientRect();
      if (!rect) return;
      const width = Math.min(RAW_PANEL_WIDTH, window.innerWidth - 16);
      setPanelPos({ top: rect.bottom + 4, left: Math.max(8, Math.min(rect.left, window.innerWidth - width - 8)) });
    };
    const closeOutside = (e: PointerEvent) => {
      const target = e.target as Node;
      if (!panelRef.current?.contains(target) && !buttonRef.current?.contains(target)) setShowRaw(false);
    };
    place();
    window.addEventListener('resize', place);
    window.addEventListener('scroll', place, true);
    document.addEventListener('pointerdown', closeOutside);
    return () => {
      window.removeEventListener('resize', place);
      window.removeEventListener('scroll', place, true);
      document.removeEventListener('pointerdown', closeOutside);
    };
  }, [showRaw]);

  const isBinary = containsControlChars(method);
  const isValidMethod = KNOWN_METHODS.has(method);

  if (isBinary || (!isValidMethod && method.length > 10)) {
    return (
      <span className="relative inline-block">
        <button
          ref={buttonRef}
          type="button"
          className="inline-flex items-center gap-1 rounded-control-sm font-mono text-caption font-semibold text-warning hover:underline"
          title={t('method.binaryTooltip')}
          aria-expanded={showRaw}
          onClick={(e) => {
            e.stopPropagation();
            setShowRaw(!showRaw);
          }}
        >
          <IconAlert size={14} />
          {isBinary ? t('method.binary') : sanitizeMethod(method)}
        </button>

        {showRaw && panelPos && createPortal(
          <div
            ref={panelRef}
            className="fixed z-[60] w-72 max-w-[calc(100vw-1rem)] rounded-control bg-inverse p-2 text-caption text-on-inverse shadow-raised"
            style={{ top: panelPos.top, left: panelPos.left }}
            // Portal events still bubble through React: keep the row from opening its detail.
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mb-1 flex items-center justify-between gap-2">
              <span className="opacity-70">{t('method.rawData')}</span>
              <button
                type="button"
                onClick={() => {
                  navigator.clipboard.writeText(method);
                }}
                className="font-semibold underline-offset-2 hover:underline"
              >
                {t('method.copy')}
              </button>
            </div>
            <code className="block max-h-32 overflow-auto whitespace-pre-wrap break-all font-mono">
              {method.split('').map((char, i) => {
                const code = char.charCodeAt(0);
                if (code < 32 || code === 127) {
                  return <span key={i} className="font-semibold underline">{'\\x'}{code.toString(16).padStart(2, '0')}</span>;
                }
                return char;
              })}
            </code>
          </div>,
          document.body,
        )}
      </span>
    );
  }

  return <span className="font-mono text-caption font-semibold text-fg">{method}</span>;
}
