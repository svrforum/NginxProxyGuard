import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { cx } from '../ui';

/**
 * A dashboard figure that opens the list behind it: blue and underlined on
 * hover and keyboard focus, and a real link, so a middle click opens a new
 * tab. `label` names the number and where it goes. Without `to` the figure
 * stays plain text.
 */
export function StatLink({ to, label, className, children }: {
  to?: string;
  label: string;
  className?: string;
  children: ReactNode;
}) {
  if (!to) return <>{children}</>;
  return (
    <Link
      to={to}
      aria-label={label}
      title={label}
      className={cx(
        'rounded-badge decoration-2 underline-offset-4 transition-[color] duration-150 ease-out',
        'hover:text-accent hover:underline focus-visible:text-accent focus-visible:underline',
        className,
      )}
    >
      {children}
    </Link>
  );
}
