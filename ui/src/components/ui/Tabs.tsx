import {
  useLayoutEffect,
  useRef,
  useState,
  type ComponentPropsWithRef,
  type ElementType,
  type HTMLAttributes,
  type KeyboardEvent,
  type ReactNode,
} from 'react';
import { cx } from './cx';
import { IconChevronLeft, IconChevronRight } from './icons';

export interface TabsProps extends HTMLAttributes<HTMLDivElement> {
  /**
   * `tablist` (default): in-page tabs made of buttons, with arrow-key movement.
   * `nav`: the tabs are route links; renders a <nav> (give it aria-label).
   */
  kind?: 'tablist' | 'nav';
  /**
   * `wrap` (default): tabs that do not fit continue on a second line, so none is ever hidden.
   * `scroll`: one line that scrolls sideways with a visible scrollbar, a faded edge and a
   * chevron on each clipped edge — only for rows where a second line would cost more than a swipe.
   */
  overflow?: 'wrap' | 'scroll';
}

const FADE = 32;

/**
 * Underlined tab row. By default it wraps, so every tab stays visible at any width.
 * With `overflow="scroll"` it stays on one line: the scrollbar is visible, the clipped
 * edge fades, and the selected tab is scrolled into view. A phone hides scrollbars, so
 * each clipped edge also carries a chevron; tapping it scrolls that way. The chevrons
 * are for pointers only: arrow keys already move between tabs and bring each into view.
 */
export function Tabs({ kind = 'tablist', overflow = 'wrap', className, style, children, onKeyDown, ...rest }: TabsProps) {
  const ref = useRef<HTMLDivElement>(null);
  const [edges, setEdges] = useState({ start: false, end: false });
  const scrolls = overflow === 'scroll';

  // Re-measure after every render (tabs can change) and on scroll/resize.
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el || !scrolls) return;
    const measure = () => {
      const start = el.scrollLeft > 1;
      const end = el.scrollLeft + el.clientWidth < el.scrollWidth - 1;
      setEdges((prev) => (prev.start === start && prev.end === end ? prev : { start, end }));
    };
    measure();
    el.addEventListener('scroll', measure, { passive: true });
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => {
      el.removeEventListener('scroll', measure);
      ro.disconnect();
    };
  });

  // Bring the selected tab into view (horizontally only, never the page).
  const selectedKey = useRef<Element | null>(null);
  useLayoutEffect(() => {
    const el = ref.current;
    const sel = el?.querySelector('[aria-selected="true"],[aria-current="page"]');
    if (!scrolls || !el || !sel || sel === selectedKey.current || !(sel instanceof HTMLElement)) return;
    selectedKey.current = sel;
    const left = sel.getBoundingClientRect().left - el.getBoundingClientRect().left + el.scrollLeft;
    if (left < el.scrollLeft) el.scrollLeft = left - FADE;
    else if (left + sel.offsetWidth > el.scrollLeft + el.clientWidth)
      el.scrollLeft = left + sel.offsetWidth - el.clientWidth + FADE;
  });

  const handleKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    onKeyDown?.(e);
    if (kind !== 'tablist' || e.defaultPrevented) return;
    const tabs = Array.from(ref.current?.querySelectorAll<HTMLElement>('[role="tab"]:not(:disabled)') ?? []);
    const i = tabs.findIndex((t) => t === document.activeElement);
    if (i < 0) return;
    let next = -1;
    if (e.key === 'ArrowRight') next = (i + 1) % tabs.length;
    else if (e.key === 'ArrowLeft') next = (i - 1 + tabs.length) % tabs.length;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = tabs.length - 1;
    if (next < 0) return;
    e.preventDefault();
    tabs[next].focus();
    tabs[next].click();
  };

  const mask =
    scrolls && (edges.start || edges.end)
      ? `linear-gradient(to right, ${edges.start ? `transparent 0, #000 ${FADE}px` : '#000 0'}, ${
          edges.end ? `#000 calc(100% - ${FADE}px), transparent 100%` : '#000 100%'
        })`
      : undefined;

  const Comp = kind === 'nav' ? 'nav' : 'div';
  const hairline = 'shadow-[inset_0_-1px_0_var(--border-subtle)]';
  if (!scrolls) {
    return (
      <Comp
        {...rest}
        ref={ref}
        role={kind === 'tablist' ? 'tablist' : undefined}
        onKeyDown={handleKeyDown}
        style={style}
        className={cx('flex min-w-0 flex-wrap gap-x-0.5', hairline, className)}
      >
        {children}
      </Comp>
    );
  }

  const scrollToward = (dir: 1 | -1) => {
    const el = ref.current;
    if (!el) return;
    const smooth = window.matchMedia('(prefers-reduced-motion: no-preference)').matches;
    el.scrollBy({ left: dir * Math.max(el.clientWidth * 0.6, 120), behavior: smooth ? 'smooth' : 'auto' });
  };

  // The caller's classes (width, padding) go on the outer box with the hairline; the
  // row scrolls inside it, and the chevrons sit over its faded edges.
  return (
    <div style={style} className={cx('relative flex min-w-0', hairline, className)}>
      <Comp
        {...rest}
        ref={ref}
        role={kind === 'tablist' ? 'tablist' : undefined}
        onKeyDown={handleKeyDown}
        style={{ maskImage: mask, WebkitMaskImage: mask }}
        className="flex min-w-0 flex-1 gap-x-0.5 overflow-x-auto [scrollbar-width:thin]"
      >
        {children}
      </Comp>
      {edges.start && <ScrollCue side="start" onClick={() => scrollToward(-1)} />}
      {edges.end && <ScrollCue side="end" onClick={() => scrollToward(1)} />}
    </div>
  );
}

/**
 * Chevron over a clipped edge of a scrolling tab row. Not a focus stop (a
 * span): it disappears once its edge is reached, which would drop focus.
 */
function ScrollCue({ side, onClick }: { side: 'start' | 'end'; onClick: () => void }) {
  const Icon = side === 'start' ? IconChevronLeft : IconChevronRight;
  return (
    <span
      aria-hidden="true"
      data-scroll-cue={side}
      onClick={onClick}
      className={cx(
        'absolute top-0 bottom-px flex w-9 cursor-pointer items-center bg-surface text-fg-muted',
        side === 'start' ? 'start-0 justify-start ps-2' : 'end-0 justify-end pe-2',
      )}
    >
      <Icon size={18} />
    </span>
  );
}

type TabOwnProps<E extends ElementType> = {
  /** Element or component to render. Default `button`; pass `Link`/`NavLink` (or `'a'`) for route tabs. */
  as?: E;
  selected?: boolean;
  icon?: ReactNode;
};

export type TabProps<E extends ElementType = 'button'> = TabOwnProps<E> &
  Omit<ComponentPropsWithRef<E>, keyof TabOwnProps<E>>;

/**
 * One tab. As a button it is role="tab" with aria-selected (put it in a
 * `Tabs kind="tablist"`); as a link it gets aria-current="page" when selected.
 */
export function Tab<E extends ElementType = 'button'>({ as, selected = false, icon, className, children, ...rest }: TabProps<E>) {
  const Comp: ElementType = as ?? 'button';
  const isButton = Comp === 'button';
  const a11y = isButton
    ? { type: 'button', role: 'tab', 'aria-selected': selected, tabIndex: selected ? 0 : -1 }
    : { 'aria-current': selected ? 'page' : undefined };
  return (
    <Comp
      {...a11y}
      {...rest}
      className={cx(
        'inline-flex h-11 shrink-0 items-center gap-1.5 border-b-2 px-3 text-[0.9375rem] leading-none font-semibold whitespace-nowrap no-underline',
        'transition-[color,border-color] duration-150 ease-out focus-visible:outline-offset-[-2px]',
        selected ? 'border-accent text-fg' : 'border-transparent text-fg-subtle hover:text-fg-muted',
        // A disabled tab (no permission) must not look like one that opens.
        'disabled:cursor-not-allowed disabled:text-fg-disabled',
        className,
      )}
    >
      {icon && (
        <span aria-hidden="true" className="inline-flex shrink-0 [&>svg]:size-[18px]">
          {icon}
        </span>
      )}
      {children}
    </Comp>
  );
}
