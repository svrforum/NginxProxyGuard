import type { MouseEvent, ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { usePermissions } from '../../hooks/usePermissions';
import { isPathOffered } from '../../navigation';
import { cx } from '../ui';

interface OfferedLinkProps {
  to: string;
  children?: ReactNode;
  className?: string;
  /**
   * Called instead of following the link on a plain left click, so a dialog
   * can ask before throwing typed input away and then navigate itself.
   * Modified clicks (new tab, new window) still follow the link.
   */
  onNavigate?: () => void;
}

/**
 * A link to another page of the app. For a role the sidebar does not offer
 * that page to, it is plain text: the link would only open the no-permission
 * screen (navigation.ts decides, as for the route guard).
 */
export function OfferedLink({ to, children, className, onNavigate }: OfferedLinkProps) {
  const perms = usePermissions();
  if (isPathOffered(to.split(/[?#]/)[0], perms) === false) {
    return <span className={cx('font-semibold text-fg-muted', className)}>{children}</span>;
  }

  const handleClick = (e: MouseEvent<HTMLAnchorElement>) => {
    if (!onNavigate || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    e.preventDefault();
    onNavigate();
  };

  return (
    <Link to={to} onClick={handleClick} className={cx('font-semibold text-accent hover:underline', className)}>
      {children}
    </Link>
  );
}
