import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, NavLink, useLocation } from 'react-router-dom';
import { usePermissions } from '../../hooks/usePermissions';
import { NAV_GROUPS, isInSection, sectionTarget, subPageRuns, visibleSubPages, type NavSection } from '../../navigation';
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
}

/**
 * The section tree. A section with sub-pages links to its first sub-page the
 * caller may open; the section holding the current route shows its sub-pages,
 * the others stay folded.
 */
export function SidebarNav({ onNavigate }: SidebarNavProps) {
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
                <SectionWithSubPages
                  key={section.key}
                  section={section}
                  open={isInSection(section, pathname)}
                  onNavigate={onNavigate}
                />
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
                      <section.icon className={isActive ? 'text-accent' : 'text-fg-subtle'} />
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
}: {
  section: NavSection;
  open: boolean;
  onNavigate?: () => void;
}) {
  const { t } = useTranslation('navigation');
  const perms = usePermissions();
  const subPages = visibleSubPages(section, perms);
  const baseId = useId();
  const Chevron = open ? IconChevronDown : IconChevronRight;

  return (
    <>
      <Link
        to={sectionTarget(section, perms)}
        onClick={onNavigate}
        aria-expanded={open}
        className={cx(itemClass, open ? 'font-semibold text-fg' : 'font-medium text-fg-muted')}
      >
        <section.icon className={open ? 'text-accent' : 'text-fg-subtle'} />
        <span className="truncate">{t(section.labelKey)}</span>
        <Chevron size={16} className="ms-auto text-fg-subtle" />
      </Link>
      {open && subPages.length > 0 && (
        <div className="ms-[19px] mt-0.5 mb-1.5 flex flex-col border-s border-subtle ps-[11px]">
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
                {run.items.map((sub) => (
                  <NavLink
                    key={sub.key}
                    to={sub.route}
                    onClick={onNavigate}
                    className={({ isActive }) =>
                      cx(subClass, isActive ? 'bg-chip font-semibold text-fg' : 'font-medium text-fg-muted')
                    }
                  >
                    {t(sub.labelKey)}
                  </NavLink>
                ))}
              </div>
            );
          })}
        </div>
      )}
    </>
  );
}
