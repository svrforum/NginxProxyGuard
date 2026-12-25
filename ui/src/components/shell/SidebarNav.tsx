import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, NavLink, useLocation } from 'react-router-dom';
import { usePermissions } from '../../hooks/usePermissions';
import { NAV_GROUPS, findNavLocation, isInSection, listedAs, sectionTarget, subPageRuns, visibleSubPages, type NavDialog, type NavSection } from '../../navigation';
import { cx, IconChevronDown, IconChevronRight } from '../ui';

// Rows are 36px, so the whole tree fits a 1280x800 screen with nothing
// expanded (44px in the touch drawer below lg). Hover and selection only
// change the background, as everywhere else.
const itemClass =
  'flex h-9 max-lg:h-11 min-w-0 items-center gap-2.5 rounded-[10px] px-2.5 text-[0.9375rem] leading-none no-underline ' +
  'transition-[background-color] duration-150 ease-out hover:bg-hover';
const subClass =
  'flex min-h-8 max-lg:min-h-11 min-w-0 items-center rounded-control-sm px-2.5 py-1 text-sm leading-[1.3] no-underline ' +
  'transition-[background-color] duration-150 ease-out hover:bg-hover';

interface SidebarNavProps {
  /** Called when a link is followed (the drawer closes itself with it). */
  onNavigate?: () => void;
  /**
   * The tree is in the touch drawer: a section with sub-pages is a button that
   * folds and unfolds them, so its pages can be seen before one is opened.
   */
  drawer?: boolean;
  /** Opens the dialog of an entry that is not a page (API tokens). */
  onOpenDialog?: (dialog: NavDialog) => void;
}

/**
 * The section tree. A section with sub-pages links to its first sub-page the
 * caller may open; the section holding the current route shows its sub-pages,
 * the others stay folded. In the drawer a section only unfolds; the section
 * holding the current route starts unfolded.
 */
export function SidebarNav({ onNavigate, onOpenDialog, drawer = false }: SidebarNavProps) {
  const { t } = useTranslation('navigation');
  const perms = usePermissions();
  const { pathname } = useLocation();
  const baseId = useId();

  return (
    <nav aria-label={t('sidebar.mainMenu')} className="flex flex-col gap-3 max-lg:gap-4">
      {NAV_GROUPS.map((group) => {
        const sections = group.sections.filter((s) => s.visible(perms));
        if (sections.length === 0) return null;
        const labelId = `${baseId}${group.key}`;
        return (
          <div
            key={group.key}
            role={group.labelKey ? 'group' : undefined}
            aria-labelledby={group.labelKey ? labelId : undefined}
            className="flex flex-col gap-0.5"
          >
            {group.labelKey && (
              <p id={labelId} className="px-2.5 pb-1.5 text-micro leading-[1.3] text-fg-subtle">
                {t(group.labelKey)}
              </p>
            )}
            {sections.map((section) =>
              section.subPages ? (
                drawer ? (
                  <DrawerSection
                    key={section.key}
                    section={section}
                    current={isInSection(section, pathname)}
                    onNavigate={onNavigate}
                    onOpenDialog={onOpenDialog}
                  />
                ) : (
                  <SectionWithSubPages
                    key={section.key}
                    section={section}
                    open={isInSection(section, pathname)}
                    onNavigate={onNavigate}
                    onOpenDialog={onOpenDialog}
                  />
                )
              ) : (
                <NavLink
                  key={section.key}
                  to={section.route}
                  onClick={onNavigate}
                  className={({ isActive }) =>
                    cx(itemClass, isActive ? 'bg-chip font-semibold text-fg' : 'font-medium text-fg-muted')
                  }
                >
                  {({ isActive }) => (
                    <>
                      <section.icon data-hue={section.hue} className={cx('hue-icon', isActive ? 'text-accent' : 'text-fg-subtle')} />
                      <span className="truncate">{t(section.labelKey)}</span>
                    </>
                  )}
                </NavLink>
              ),
            )}
          </div>
        );
      })}
    </nav>
  );
}

function SectionWithSubPages({
  section,
  open,
  onNavigate,
  onOpenDialog,
}: {
  section: NavSection;
  open: boolean;
  onNavigate?: () => void;
  onOpenDialog?: (dialog: NavDialog) => void;
}) {
  const perms = usePermissions();
  return (
    <>
      <Link
        to={sectionTarget(section, perms)}
        onClick={onNavigate}
        aria-expanded={open}
        className={cx(itemClass, open ? 'font-semibold text-fg' : 'font-medium text-fg-muted')}
      >
        <SectionLabel section={section} open={open} current={open} />
      </Link>
      {open && <SubPageList section={section} onNavigate={onNavigate} onOpenDialog={onOpenDialog} />}
    </>
  );
}

/**
 * Drawer form: the section folds and unfolds its pages; only a page link
 * navigates. The section holding the current page starts unfolded and keeps
 * its emphasis however the others are folded.
 */
function DrawerSection({
  section,
  current,
  onNavigate,
  onOpenDialog,
}: {
  section: NavSection;
  current: boolean;
  onNavigate?: () => void;
  onOpenDialog?: (dialog: NavDialog) => void;
}) {
  const [open, setOpen] = useState(current);
  const listId = useId();
  return (
    <>
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        aria-controls={open ? listId : undefined}
        className={cx(itemClass, 'w-full text-start', current ? 'font-semibold text-fg' : 'font-medium text-fg-muted')}
      >
        <SectionLabel section={section} open={open} current={current} />
      </button>
      {open && <SubPageList id={listId} section={section} onNavigate={onNavigate} onOpenDialog={onOpenDialog} />}
    </>
  );
}

function SectionLabel({ section, open, current }: { section: NavSection; open: boolean; current: boolean }) {
  const { t } = useTranslation('navigation');
  const Chevron = open ? IconChevronDown : IconChevronRight;
  return (
    <>
      <section.icon data-hue={section.hue} className={cx('hue-icon', current ? 'text-accent' : 'text-fg-subtle')} />
      <span className="truncate">{t(section.labelKey)}</span>
      <Chevron size={16} className="ms-auto text-fg-subtle" />
    </>
  );
}

function SubPageList({ id, section, onNavigate, onOpenDialog }: {
  id?: string;
  section: NavSection;
  onNavigate?: () => void;
  onOpenDialog?: (dialog: NavDialog) => void;
}) {
  const { t } = useTranslation('navigation');
  const perms = usePermissions();
  const { pathname } = useLocation();
  const subPages = visibleSubPages(section, perms);
  const here = findNavLocation(pathname);
  const current = here.section === section && here.subPage ? listedAs(section, here.subPage, perms) : undefined;
  const baseId = useId();
  return (
    <>
      {subPages.length > 0 && (
        <div id={id} className="ms-[19px] mt-0.5 mb-1.5 flex flex-col border-s border-subtle ps-[11px]">
          {subPageRuns(subPages).map((run, ri) => {
            const labelId = `${baseId}run${ri}`;
            return (
              // Runs are 8px apart (the groups the Settings tab row had); a run may carry a caption.
              <div
                key={run.items[0].key}
                role={run.labelKey ? 'group' : undefined}
                aria-labelledby={run.labelKey ? labelId : undefined}
                className={cx('flex flex-col gap-px', ri > 0 && 'mt-2')}
              >
                {run.labelKey && (
                  <p id={labelId} className="px-2.5 pt-1 pb-1 text-micro leading-[1.3] text-fg-subtle">
                    {t(run.labelKey)}
                  </p>
                )}
                {run.items.map(({ key, route, dialog, labelKey }) =>
                  dialog ? (
                    // Opens a dialog over the current page: not a page, so never marked current.
                    <button
                      key={key}
                      type="button"
                      onClick={() => onOpenDialog?.(dialog)}
                      className={cx(subClass, 'w-full text-start font-medium text-fg-muted')}
                    >
                      {t(labelKey)}
                    </button>
                  ) : (
                    <Link
                      key={key}
                      to={route ?? '/'}
                      onClick={onNavigate}
                      // "true" when the page is one this entry leads to.
                      aria-current={current?.key !== key ? undefined : here.subPage?.key === key ? 'page' : 'true'}
                      className={cx(subClass, current?.key === key ? 'bg-chip font-semibold text-fg' : 'font-medium text-fg-muted')}
                    >
                      {t(labelKey)}
                    </Link>
                  ),
                )}
              </div>
            );
          })}
        </div>
      )}
    </>
  );
}
