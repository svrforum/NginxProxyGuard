import { useCallback, useEffect, useLayoutEffect, useRef, useState, useSyncExternalStore, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useLocation } from 'react-router-dom';
import { useDialogFocus } from '../../hooks/useDialogFocus';
import { useEscapeKey } from '../../hooks/useEscapeKey';
import { DocumentTitle, InstanceNameBadge } from '../header/InstanceHeader';
import { findNavLocation } from '../../navigation';
import { BrandMark, Button, IconButton, IconMenu, IconRefresh, IconX, IconSearch } from '../ui';
import { SidebarFoot, type SidebarFootProps } from './SidebarFoot';
import { SidebarNav } from './SidebarNav';
import { IS_MAC } from './useQuickSearchKey';

const DESKTOP = '(min-width: 1024px)';

function useIsDesktop(): boolean {
  return useSyncExternalStore(
    (notify) => {
      const mq = window.matchMedia(DESKTOP);
      mq.addEventListener('change', notify);
      return () => mq.removeEventListener('change', notify);
    },
    () => window.matchMedia(DESKTOP).matches,
  );
}

interface AppShellProps extends SidebarFootProps {
  /** Where the brand links to: the first page the role can open. */
  homePath: string;
  /** Opens the quick search (Ctrl+K). */
  onOpenSearch: () => void;
  children: ReactNode;
}

/**
 * The signed-in frame: a 232px sidebar from `lg` up; below that a top bar
 * whose menu button opens the same sidebar as a drawer. Only one of the two
 * is in the DOM at a time, so every control exists once.
 */
export function AppShell({ homePath, onOpenSearch, children, ...foot }: AppShellProps) {
  const isDesktop = useIsDesktop();
  const [drawerOpen, setDrawerOpen] = useState(false);
  const closeDrawer = useCallback(() => setDrawerOpen(false), []);
  const { pathname } = useLocation();

  // The drawer closes on navigation and when the window grows into the sidebar layout.
  useEffect(() => closeDrawer(), [pathname, isDesktop, closeDrawer]);

  // Actions taken from the drawer close it first, so their dialog is not under it.
  const footFromDrawer: SidebarFootProps = {
    ...foot,
    onSyncAll: () => {
      closeDrawer();
      foot.onSyncAll();
    },
    onOpenAccount: (tab) => {
      closeDrawer();
      foot.onOpenAccount(tab);
    },
  };

  return (
    <div className="flex min-h-dvh flex-col bg-page lg:flex-row">
      <DocumentTitle />
      <SkipLink />
      {isDesktop ? (
        <aside
          data-testid="app-sidebar"
          className="surface sticky top-0 flex h-dvh w-[232px] shrink-0 flex-col border-e border-transparent bg-surface py-4"
        >
          <SidebarBody homePath={homePath} foot={foot} onOpenSearch={onOpenSearch} />
        </aside>
      ) : (
        <MobileTopBar homePath={homePath} onOpenMenu={() => setDrawerOpen(true)} onOpenSearch={onOpenSearch} {...foot} />
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        {/* tabIndex -1: the skip link moves focus here; it is not a stop of its own. */}
        <main
          id={MAIN_ID}
          tabIndex={-1}
          className="mx-auto w-full max-w-[1360px] flex-1 p-4 outline-none lg:px-8 lg:pt-7 lg:pb-9"
        >
          {children}
        </main>
        <AppFooter />
      </div>

      {!isDesktop && drawerOpen && <Drawer homePath={homePath} foot={footFromDrawer} onClose={closeDrawer} />}
    </div>
  );
}

const MAIN_ID = 'main-content';

/**
 * The shell's first stop for the keyboard: it jumps past the sidebar (17 stops
 * or more) to the page. Hidden until it has focus.
 */
function SkipLink() {
  const { t } = useTranslation('navigation');
  return (
    <a
      href={`#${MAIN_ID}`}
      onClick={(e) => {
        // Focus only: following the hash would add it to the route's URL.
        e.preventDefault();
        document.getElementById(MAIN_ID)?.focus();
      }}
      className="sr-only focus:not-sr-only focus:fixed focus:start-3 focus:top-3 focus:z-[70] focus:rounded-control focus:bg-surface focus:px-4 focus:py-2.5 focus:text-sm focus:font-semibold focus:text-fg focus:shadow-raised"
    >
      {t('sidebar.skipToContent')}
    </a>
  );
}

/**
 * Brand at the top, the section tree in the middle (the only part that
 * scrolls), the foot pinned at the bottom. Shared by the sidebar and the drawer.
 */
function SidebarBody({ homePath, foot, onOpenSearch, onNavigate, closeButton, drawer = false }: {
  homePath: string;
  /** The sidebar only: on a phone the search is in the top bar. */
  onOpenSearch?: () => void;
  foot: SidebarFootProps;
  onNavigate?: () => void;
  closeButton?: ReactNode;
  drawer?: boolean;
}) {
  const scrollRef = useRef<HTMLDivElement>(null);
  const [edges, setEdges] = useState({ above: false, below: false });
  const { pathname } = useLocation();

  // Bring the current page's link into view inside the tree (never scroll the page itself).
  useLayoutEffect(() => {
    const box = scrollRef.current;
    const current = box?.querySelector('[aria-current="page"]');
    if (!box || !(current instanceof HTMLElement)) return;
    const b = box.getBoundingClientRect();
    const c = current.getBoundingClientRect();
    if (c.top < b.top || c.bottom > b.bottom) {
      box.scrollTop += c.top - b.top - (b.height - c.height) / 2;
    }
  }, [pathname]);

  // Cue: while items are scrolled out of view, a hairline shows on that edge of the tree
  // (the foot's top edge for items below, the brand's bottom edge for items above).
  useLayoutEffect(() => {
    const box = scrollRef.current;
    if (!box) return;
    const measure = () => {
      const above = box.scrollTop > 1;
      const below = box.scrollTop + box.clientHeight < box.scrollHeight - 1;
      setEdges((prev) => (prev.above === above && prev.below === below ? prev : { above, below }));
    };
    measure();
    box.addEventListener('scroll', measure, { passive: true });
    const ro = new ResizeObserver(measure);
    ro.observe(box);
    if (box.firstElementChild) ro.observe(box.firstElementChild);
    return () => {
      box.removeEventListener('scroll', measure);
      ro.disconnect();
    };
  }, []);

  return (
    <>
      <div
        className={`mx-3 flex shrink-0 items-center gap-2 border-b pb-5 transition-[border-color] duration-150 ease-out ${
          edges.above ? 'border-control' : 'border-transparent'
        }`}
      >
        <Brand homePath={homePath} onClick={onNavigate} />
        {closeButton}
      </div>
      {onOpenSearch && <SearchButton onClick={onOpenSearch} />}
      <div ref={scrollRef} data-testid="sidebar-scroll" className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-3 py-2">
        <SidebarNav onNavigate={onNavigate} drawer={drawer} onOpenDialog={foot.onOpenAccount} />
      </div>
      <div
        data-more-below={edges.below || undefined}
        className={`shrink-0 border-t pt-3 transition-[border-color] duration-150 ease-out ${
          edges.below ? 'border-control' : 'border-transparent'
        }`}
      >
        <SidebarFoot {...foot} />
      </div>
    </>
  );
}

const SHORTCUT = IS_MAC ? '⌘K' : 'Ctrl K';

function SearchButton({ onClick }: { onClick: () => void }) {
  const { t } = useTranslation('navigation');
  return (
    <button
      type="button"
      onClick={onClick}
      aria-haspopup="dialog"
      aria-keyshortcuts={IS_MAC ? 'Meta+K' : 'Control+K'}
      className="mx-3 mt-3 mb-1 flex h-9 shrink-0 items-center gap-2 rounded-control bg-control px-3 text-sm text-fg-muted transition-[background-color] duration-150 ease-out hover:bg-control-hover"
    >
      <IconSearch size={16} aria-hidden="true" />
      <span className="flex-1 text-start">{t('quickSearch.open')}</span>
      <kbd className="font-sans text-caption text-fg-subtle">{SHORTCUT}</kbd>
    </button>
  );
}

function Brand({ homePath, onClick }: { homePath: string; onClick?: () => void }) {
  const { t } = useTranslation('navigation');
  return (
    <Link
      to={homePath}
      onClick={onClick}
      className="flex min-w-0 flex-1 items-center gap-2.5 rounded-control-sm px-2 pt-1 no-underline"
    >
      <BrandMark size={32} alt="" />
      <span className="min-w-0">
        <span className="block truncate text-[0.9375rem] leading-[1.2] font-bold text-fg">
          {t('header.nginxProxyGuard')}
        </span>
        <InstanceNameBadge
          fallback={
            <span title={t('header.subtitle')} className="block truncate text-micro leading-[1.3] font-medium text-fg-subtle">
              {t('header.subtitle')}
            </span>
          }
        />
      </span>
    </Link>
  );
}

function MobileTopBar({
  homePath,
  onOpenMenu,
  isSyncing,
  canSync,
  onSyncAll,
  onOpenSearch,
}: { homePath: string; onOpenMenu: () => void; onOpenSearch: () => void } & SidebarFootProps) {
  const { t } = useTranslation(['navigation', 'common']);
  return (
    <header className="surface sticky top-0 z-30 flex h-14 items-center gap-1 border-b border-subtle bg-surface px-2">
      <Button
        variant="ghost"
        size="lg"
        leadingIcon={<IconMenu />}
        onClick={onOpenMenu}
        aria-haspopup="dialog"
        className="px-3"
      >
        {t('sidebar.openMenu')}
      </Button>
      {/* With the tree in the drawer, the bar says where you are. The mark links home. */}
      <Link to={homePath} aria-label={t('header.nginxProxyGuard')} className="shrink-0 rounded-control-sm p-1">
        <BrandMark size={28} alt="" />
      </Link>
      <CurrentLocation />
      <IconButton variant="ghost" size="lg" icon={<IconSearch />} onClick={onOpenSearch} aria-haspopup="dialog" aria-label={t('quickSearch.title')} title={t('quickSearch.title')} />
      {/* Sync All stays one tap away, as it was in the old header. */}
      <IconButton
        variant="ghost"
        size="lg"
        icon={<IconRefresh />}
        loading={isSyncing}
        onClick={onSyncAll}
        disabled={!canSync}
        aria-label={t('common:actions.syncAll')}
        title={canSync ? t('common:actions.syncAll') : t('common:noPermission')}
      />
    </header>
  );
}

/** "Section / Sub-page" for the current route, each line truncated; the full path is in the tooltip. */
function CurrentLocation() {
  const { t } = useTranslation('navigation');
  const { pathname } = useLocation();
  const { section, subPage } = findNavLocation(pathname);
  const sectionLabel = section ? t(section.labelKey) : t('header.nginxProxyGuard');
  const subLabel = subPage ? t(subPage.labelKey) : undefined;
  const full = subLabel ? `${sectionLabel} / ${subLabel}` : sectionLabel;
  return (
    <p data-testid="current-location" title={full} className="min-w-0 flex-1 px-1">
      {subLabel ? (
        <>
          <span className="block truncate text-micro leading-[1.3] font-medium text-fg-subtle">{sectionLabel}</span>
          <span className="block truncate text-sm leading-[1.3] font-semibold text-fg">{subLabel}</span>
        </>
      ) : (
        <span className="block truncate text-[0.9375rem] leading-[1.3] font-semibold text-fg">{sectionLabel}</span>
      )}
    </p>
  );
}

function Drawer({ homePath, foot, onClose }: { homePath: string; foot: SidebarFootProps; onClose: () => void }) {
  const { t } = useTranslation(['navigation', 'common']);
  const { panelRef, onKeyDown } = useDialogFocus();
  useEscapeKey(onClose);

  // The page behind must not scroll while the drawer is open.
  useEffect(() => {
    const root = document.documentElement;
    const prev = root.style.overflow;
    root.style.overflow = 'hidden';
    return () => {
      root.style.overflow = prev;
    };
  }, []);

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={t('sidebar.mainMenu')}
      className="fixed inset-0 z-40 flex bg-scrim"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={panelRef}
        tabIndex={-1}
        onKeyDown={onKeyDown}
        data-testid="app-sidebar"
        className="surface flex h-full w-[min(304px,88vw)] flex-col bg-surface py-4 shadow-modal outline-none"
      >
        <SidebarBody
          homePath={homePath}
          foot={foot}
          onNavigate={onClose}
          drawer
          closeButton={
            <IconButton variant="ghost" icon={<IconX />} aria-label={t('common:buttons.close')} title={t('common:buttons.close')} onClick={onClose} />
          }
        />
      </div>
    </div>
  );
}

function AppFooter() {
  const { t } = useTranslation('navigation');
  const link = 'text-fg-subtle underline decoration-1 underline-offset-2 transition-[color] duration-150 ease-out hover:text-fg';
  return (
    <footer className="mx-auto flex w-full max-w-[1360px] flex-wrap items-center justify-between gap-x-6 gap-y-2 px-4 pt-2 pb-6 text-caption text-fg-subtle lg:px-8">
      <nav aria-label={t('footer.support')} className="flex flex-wrap items-center gap-x-4 gap-y-1">
        <a href="https://github.com/svrforum/NginxProxyGuard" target="_blank" rel="noopener noreferrer" className={link}>
          {t('footer.github')}
        </a>
        <a href="https://www.buymeacoffee.com/svrforum" target="_blank" rel="noopener noreferrer" className={link}>
          {t('footer.sponsor')}
        </a>
        <a href="https://nginxproxyguard.com/en/docs/introduction" target="_blank" rel="noopener noreferrer" className={link}>
          {t('footer.documentation')}
        </a>
      </nav>
      <p>
        © {new Date().getFullYear()} Nginx Proxy Guard. {t('footer.allRightsReserved')}
      </p>
    </footer>
  );
}
