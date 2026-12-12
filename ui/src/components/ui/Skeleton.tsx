import type { ComponentPropsWithRef } from 'react';
import { cx } from './cx';

/** Loading placeholder. Size it with className (e.g. "h-4 w-32"). */
export function Skeleton({ className, ...rest }: ComponentPropsWithRef<'span'>) {
  return (
    <span
      aria-hidden="true"
      {...rest}
      className={cx('block rounded-control-sm bg-well motion-safe:animate-pulse', className)}
    />
  );
}
