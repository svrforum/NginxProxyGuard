import { Fragment, useId } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, NavLink, useLocation } from 'react-router-dom';
import { usePermissions } from '../../hooks/usePermissions';
import { NAV_GROUPS, isInSection, sectionTarget, visibleSubPages, type NavSection } from '../../navigation';
import { cx, IconChevronDown, IconChevronRight } from '../ui';

// Rows are 40px (44px in the touch drawer below lg). Hover and selection only
// change the background, as everywhere else.
const itemClass =
  'flex h-10 max-lg:h-11 min-w-0 items-center gap-2.5 rounded-[10px] px-2.5 text-[0.9375rem] leading-none no-underline ' +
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
    <nav aria-label={t('sidebar.mainMenu')} className="flex flex-col gap-4">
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
        <div className="ms-[19px] mt-0.5 mb-1.5 flex flex-col gap-px border-s border-subtle ps-[11px]">
          {subPages.map((sub, i) => (
            <Fragment key={sub.key}>
              {/* A new run of Settings sub-pages starts after an 8px gap, as the tab row grouped them. */}
              {i > 0 && sub.group && sub.group !== subPages[i - 1].group && <span aria-hidden="true" className="h-2 shrink-0" />}
              <NavLink
                to={sub.route}
                onClick={onNavigate}
                className={({ isActive }) =>
                  cx(subClass, isActive ? 'bg-chip font-semibold text-fg' : 'font-medium text-fg-muted')
                }
              >
                {t(sub.labelKey)}
              </NavLink>
            </Fragment>
          ))}
        </div>
      )}
    </>
  );
}
