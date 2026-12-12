import type { ComponentPropsWithRef, ReactNode } from 'react';
import { cx } from './cx';

export interface RadioProps extends Omit<ComponentPropsWithRef<'input'>, 'type' | 'size'> {
  label?: ReactNode;
}

/** Native radio, restyled to match Checkbox. Group several with the same `name`. */
export function Radio({ label, className, disabled, ...rest }: RadioProps) {
  const dot = (
    <span className={cx('inline-grid size-5 shrink-0 place-items-center', !label && className)}>
      <input
        {...rest}
        type="radio"
        disabled={disabled}
        className={cx(
          'peer col-start-1 row-start-1 m-0 size-5 appearance-none rounded-full border-[1.5px] border-control bg-surface',
          'transition-[background-color,border-color] duration-150 ease-out',
          'checked:border-accent checked:bg-accent disabled:cursor-not-allowed disabled:opacity-50',
        )}
      />
      <span
        aria-hidden="true"
        className="pointer-events-none col-start-1 row-start-1 size-2 rounded-full bg-white opacity-0 peer-checked:opacity-100"
      />
    </span>
  );
  if (!label) return dot;
  return (
    <label
      className={cx(
        'inline-flex items-center gap-2.5',
        disabled ? 'cursor-not-allowed text-fg-disabled' : 'cursor-pointer text-fg',
        className,
      )}
    >
      {dot}
      <span>{label}</span>
    </label>
  );
}
