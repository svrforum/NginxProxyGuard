import {
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { useTranslation } from 'react-i18next';
import { ModalShell } from '../common/ModalShell';
import { Button } from './Button';
import { ConfirmContext, type Confirm, type ConfirmOptions } from './useConfirm';

/**
 * In-app replacement for window.confirm(): `await confirm({...})` resolves true
 * when the action button is pressed and false on Cancel, Esc or a click outside.
 * One dialog at a time — asking again while one is open answers the first "no".
 */
export function ConfirmProvider({ children }: { children: ReactNode }) {
  const [open, setOpen] = useState(false);
  // Kept after closing so the text does not vanish during the leave animation.
  const [options, setOptions] = useState<ConfirmOptions | null>(null);
  const resolver = useRef<((value: boolean) => void) | null>(null);
  const titleId = useId();

  const settle = useCallback((value: boolean) => {
    resolver.current?.(value);
    resolver.current = null;
    setOpen(false);
  }, []);

  const confirm = useCallback<Confirm>((next) => {
    resolver.current?.(false);
    return new Promise<boolean>((resolve) => {
      resolver.current = resolve;
      setOptions(next);
      setOpen(true);
    });
  }, []);

  // Unmounting with a question still open answers it "no" rather than leaving the caller waiting.
  useEffect(() => () => resolver.current?.(false), []);

  return (
    <ConfirmContext.Provider value={confirm}>
      {children}
      <ModalShell isOpen={open} onClose={() => settle(false)} panelClassName="max-w-md" labelledById={titleId}>
        {options && <ConfirmBody options={options} titleId={titleId} onSettle={settle} />}
      </ModalShell>
    </ConfirmContext.Provider>
  );
}

function ConfirmBody({
  options,
  titleId,
  onSettle,
}: {
  options: ConfirmOptions;
  titleId: string;
  onSettle: (value: boolean) => void;
}) {
  const { t } = useTranslation('common');
  const descriptionId = useId();
  const cancelRef = useRef<HTMLButtonElement>(null);
  const acceptRef = useRef<HTMLButtonElement>(null);
  const danger = options.tone === 'danger';

  // A destructive question starts on Cancel so Enter cannot delete by reflex; an
  // ordinary one starts on the action. The microtask runs after ModalShell's own
  // focus effect (a parent effect, so it runs after this one): the shell first
  // remembers the opener and focuses the panel, then focus moves to the button.
  useEffect(() => {
    queueMicrotask(() => (danger ? cancelRef : acceptRef).current?.focus());
  }, [danger]);

  return (
    <div data-testid="confirm-dialog" aria-describedby={options.description ? descriptionId : undefined} className="p-6">
      <h2 id={titleId} className="text-title-2 text-fg text-balance break-words">
        {options.title}
      </h2>
      {options.description && (
        <div id={descriptionId} className="mt-2 text-body text-fg-muted break-words">
          {options.description}
        </div>
      )}
      <div className="mt-6 flex flex-wrap justify-end gap-2">
        <Button ref={cancelRef} variant="secondary" data-testid="confirm-dialog-cancel" onClick={() => onSettle(false)}>
          {options.cancelLabel ?? t('buttons.cancel')}
        </Button>
        <Button
          ref={acceptRef}
          variant={danger ? 'dangerSolid' : 'primary'}
          data-testid="confirm-dialog-accept"
          onClick={() => onSettle(true)}
        >
          {options.confirmLabel}
        </Button>
      </div>
    </div>
  );
}
