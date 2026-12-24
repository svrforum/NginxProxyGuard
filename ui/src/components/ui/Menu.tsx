import {
  cloneElement,
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type ComponentPropsWithRef,
  type KeyboardEvent,
  type MouseEvent,
  type ReactElement,
  type ReactNode,
  type Ref,
} from 'react';
import { createPortal } from 'react-dom';
import { cx } from './cx';
import { IconCheck } from './icons';
import { mergeRefs } from './mergeRefs';

interface TriggerProps {
  id?: string;
  ref?: Ref<HTMLElement>;
  onClick?: (e: MouseEvent<HTMLElement>) => void;
  onKeyDown?: (e: KeyboardEvent<HTMLElement>) => void;
  'aria-haspopup'?: 'menu';
  'aria-expanded'?: boolean;
  'aria-controls'?: string;
}

export interface MenuProps {
  /** The button that opens the menu, usually an IconButton. Its click and key handlers are kept. */
  trigger: ReactElement<TriggerProps>;
  /** MenuItem and MenuSeparator elements. */
  children: ReactNode;
  /** Which trigger edge the menu lines up with. Default `end`. */
  align?: 'start' | 'end';
  /** Classes for the menu panel (e.g. a wider min-width). */
  className?: string;
}

const MenuContext = createContext<(() => void) | null>(null);
const GAP = 4;
const MARGIN = 8;

const enabledItems = (menu: HTMLElement | null) =>
  Array.from(menu?.querySelectorAll<HTMLElement>('[role^="menuitem"]:not(:disabled)') ?? []);

/**
 * Popover menu (role="menu"), rendered in a portal so overflow-hidden parents
 * and modals cannot clip it. Opens below the trigger (above when there is no
 * room). Focus moves to the first item once the menu is placed (ArrowUp on the
 * trigger: the last), arrow keys and Home/End move between items, Enter/Space
 * activate, Esc/Tab/outside click close it, and focus goes back to the trigger.
 */
export function Menu({ trigger, children, align = 'end', className }: MenuProps) {
  const [open, setOpen] = useState(false);
  const [pos, setPos] = useState<{ top: number; left: number } | null>(null);
  // Which item takes focus once the menu is placed. Focus cannot move earlier:
  // until then the panel is visibility:hidden, and hidden elements refuse focus.
  const focusOnPlace = useRef<'first' | 'last' | null>(null);
  const triggerRef = useRef<HTMLElement | null>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const autoId = useId();
  const triggerId = trigger.props.id ?? `${autoId}trigger`;
  const menuId = `${autoId}menu`;

  const close = useCallback((returnFocus = true) => {
    setOpen(false);
    setPos(null);
    if (returnFocus) triggerRef.current?.focus();
  }, []);

  const place = useCallback(() => {
    const t = triggerRef.current;
    const m = menuRef.current;
    if (!t || !m) return;
    const r = t.getBoundingClientRect();
    const w = m.offsetWidth;
    const h = m.offsetHeight;
    let top = r.bottom + GAP;
    if (top + h > window.innerHeight - MARGIN && r.top - GAP - h >= MARGIN) top = r.top - GAP - h;
    let left = align === 'end' ? r.right - w : r.left;
    left = Math.min(Math.max(left, MARGIN), window.innerWidth - w - MARGIN);
    setPos({ top, left });
  }, [align]);

  useLayoutEffect(() => {
    if (open) place();
  }, [open, place]);

  const items = () => enabledItems(menuRef.current);

  // Runs after the render that made the panel visible. With every item
  // disabled the panel itself takes focus, so Esc and Tab still work.
  useLayoutEffect(() => {
    const which = focusOnPlace.current;
    if (!open || !pos || !which) return;
    focusOnPlace.current = null;
    const list = enabledItems(menuRef.current);
    const target = which === 'last' ? list[list.length - 1] : list[0];
    (target ?? menuRef.current)?.focus({ preventScroll: true });
  }, [open, pos]);

  const openMenu = (which: 'first' | 'last') => {
    focusOnPlace.current = which;
    setOpen(true);
  };

  useEffect(() => {
    if (!open) return;
    const onPointer = (e: PointerEvent) => {
      const target = e.target as Node;
      if (menuRef.current?.contains(target) || triggerRef.current?.contains(target)) return;
      close(false);
    };
    document.addEventListener('pointerdown', onPointer, true);
    window.addEventListener('resize', place);
    window.addEventListener('scroll', place, true);
    return () => {
      document.removeEventListener('pointerdown', onPointer, true);
      window.removeEventListener('resize', place);
      window.removeEventListener('scroll', place, true);
    };
  }, [open, close, place]);

  const onMenuKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const list = items();
    const i = list.findIndex((el) => el === document.activeElement);
    if (e.key === 'ArrowDown') list[(i + 1) % list.length]?.focus();
    else if (e.key === 'ArrowUp') list[(i - 1 + list.length) % list.length]?.focus();
    else if (e.key === 'Home') list[0]?.focus();
    else if (e.key === 'End') list[list.length - 1]?.focus();
    else if (e.key === 'Escape' || e.key === 'Tab') close();
    else return;
    // Keep Esc from also closing an enclosing modal (its listener is on document).
    e.preventDefault();
    e.stopPropagation();
  };

  const triggerEl = cloneElement(trigger, {
    id: triggerId,
    ref: mergeRefs(trigger.props.ref, triggerRef),
    'aria-haspopup': 'menu',
    'aria-expanded': open,
    'aria-controls': open ? menuId : undefined,
    onClick: (e: MouseEvent<HTMLElement>) => {
      trigger.props.onClick?.(e);
      if (e.defaultPrevented) return;
      if (open) close(false);
      else openMenu('first');
    },
    onKeyDown: (e: KeyboardEvent<HTMLElement>) => {
      trigger.props.onKeyDown?.(e);
      if (e.defaultPrevented) return;
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        const which = e.key === 'ArrowUp' ? 'last' : 'first';
        if (!open) openMenu(which);
        else {
          const list = items();
          list[which === 'last' ? list.length - 1 : 0]?.focus({ preventScroll: true });
        }
      } else if (open && e.key === 'Escape') {
        // Open by pointer with focus still here: Esc closes the menu, not the page's dialog.
        e.preventDefault();
        e.stopPropagation();
        close();
      }
    },
  });

  return (
    <>
      {triggerEl}
      {open &&
        createPortal(
          <MenuContext.Provider value={close}>
            <div
              ref={menuRef}
              id={menuId}
              role="menu"
              tabIndex={-1}
              aria-labelledby={triggerId}
              onKeyDown={onMenuKeyDown}
              style={pos ? { top: pos.top, left: pos.left } : { top: 0, left: 0, visibility: 'hidden' }}
              className={cx(
                'surface fixed z-[60] flex max-h-[min(24rem,calc(100dvh-16px))] min-w-52 max-w-[calc(100vw-16px)] flex-col overflow-y-auto',
                'rounded-[14px] border border-transparent bg-raised p-1.5 text-fg shadow-raised outline-none',
                className,
              )}
            >
              {children}
            </div>
          </MenuContext.Provider>,
          document.body,
        )}
    </>
  );
}

export interface MenuItemProps extends Omit<ComponentPropsWithRef<'button'>, 'onSelect'> {
  icon?: ReactNode;
  /** Destructive action: danger text and icon. */
  danger?: boolean;
  /** Called on click or Enter/Space; the menu then closes, unless `checked` is set. */
  onSelect?: () => void;
  /** One of several choices (role="menuitemradio"). The menu stays open, so they can be tried in turn. */
  checked?: boolean;
}

export function MenuItem({ icon, danger = false, onSelect, checked, onClick, className, children, ...rest }: MenuItemProps) {
  const close = useContext(MenuContext);
  return (
    <button
      {...rest}
      type="button"
      role={checked === undefined ? 'menuitem' : 'menuitemradio'}
      aria-checked={checked}
      tabIndex={-1}
      onClick={(e) => {
        onClick?.(e);
        if (e.defaultPrevented) return;
        if (checked === undefined) close?.();
        onSelect?.();
      }}
      className={cx(
        'flex min-h-9 w-full shrink-0 items-center gap-2.5 rounded-control-sm px-2.5 py-2 text-start text-sm leading-tight font-medium',
        'transition-[background-color] duration-150 ease-out hover:bg-hover focus-visible:bg-hover focus-visible:outline-offset-[-2px]',
        'disabled:cursor-not-allowed disabled:text-fg-disabled',
        danger ? 'text-danger' : 'text-fg',
        className,
      )}
    >
      {icon && (
        <span aria-hidden="true" className={cx('inline-flex shrink-0 [&>svg]:size-[18px]', !danger && 'text-fg-subtle')}>
          {icon}
        </span>
      )}
      <span className="min-w-0">{children}</span>
      {checked && <IconCheck size={16} className="ms-auto shrink-0 text-accent" />}
    </button>
  );
}

export function MenuSeparator({ className }: { className?: string }) {
  return <div role="separator" className={cx('mx-1 my-1.5 shrink-0 border-t border-subtle', className)} />;
}
