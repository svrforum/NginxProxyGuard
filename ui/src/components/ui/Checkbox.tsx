import type { ComponentPropsWithRef, ReactNode } from 'react';
import { cx } from './cx';
import { IconCheck } from './icons';

export interface CheckboxProps extends Omit<ComponentPropsWithRef<'input'>, 'type' | 'size'> {
  /** Visible label after the box. Without it, give the input an aria-label. */
  label?: ReactNode;
}

/** Native checkbox, restyled: 20px box, control border, accent fill and white check when on. */
export function Checkbox({ label, className, disabled, ...rest }: CheckboxProps) {
  const box = (
    <span className={cx('inline-grid size-5 shrink-0 place-items-center', !label && className)}>
      <input
        {...rest}
        type="checkbox"
        disabled={disabled}
        className={cx(
          'peer col-start-1 row-start-1 m-0 size-5 appearance-none rounded-badge border-[1.5px] border-control bg-surface',
          'transition-[background-color,border-color] duration-150 ease-out',
          'checked:border-accent checked:bg-accent disabled:cursor-not-allowed disabled:opacity-50',
        )}
      />
      <IconCheck
        size={14}
        strokeWidth={2.75}
        className="pointer-events-none col-start-1 row-start-1 text-on-accent opacity-0 peer-checked:opacity-100"
      />
    </span>
  );
  if (!label) return box;
  return (
    <label
      className={cx(
        'inline-flex items-center gap-2.5',
        disabled ? 'cursor-not-allowed text-fg-disabled' : 'cursor-pointer text-fg',
        className,
      )}
    >
      {box}
      <span>{label}</span>
    </label>
  );
}
