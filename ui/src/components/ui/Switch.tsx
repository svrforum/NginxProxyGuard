import type { ComponentPropsWithRef, ReactNode } from 'react';
import { cx } from './cx';

type SwitchLabelling =
  | { /** Visible label, rendered after the switch and used as its name. */ label: ReactNode }
  | { label?: undefined; 'aria-label': string }
  | { label?: undefined; 'aria-labelledby': string };

export type SwitchProps = Omit<
  ComponentPropsWithRef<'button'>,
  'onChange' | 'role' | 'aria-checked' | 'children' | 'type'
> &
  SwitchLabelling & {
    checked: boolean;
    onChange?: (checked: boolean) => void;
  };

/**
 * role="switch" button. Off: neutral track with a 1px control ring (3.1:1 on
 * a surface — keep switches inside a Card/Section). On: accent track.
 */
export function Switch({ checked, onChange, label, disabled, className, onClick, ...rest }: SwitchProps) {
  const control = (
    <button
      {...rest}
      type="button"
      role="switch"
      aria-checked={checked}
      disabled={disabled}
      onClick={(e) => {
        onClick?.(e);
        if (!e.defaultPrevented) onChange?.(!checked);
      }}
      className={cx(
        'relative inline-flex h-[26px] w-11 shrink-0 rounded-full p-0',
        'transition-[background-color,box-shadow] duration-150 ease-out motion-reduce:transition-none',
        'disabled:cursor-not-allowed disabled:opacity-50',
        checked ? 'bg-accent' : 'bg-[var(--switch-off)] shadow-[inset_0_0_0_1px_var(--border-control)]',
        label ? undefined : className,
      )}
    >
      <span
        aria-hidden="true"
        className={cx(
          'absolute top-[3px] left-[3px] size-5 rounded-full shadow-[0_1px_2px_oklch(0_0_0/0.25)]',
          'transition-[translate] duration-150 ease-out motion-reduce:transition-none',
          // What is legible on the accent; white in every theme but dark Ink, whose accent is white.
          checked ? 'translate-x-[18px] bg-[var(--text-on-accent)]' : 'bg-white',
        )}
      />
    </button>
  );
  if (!label) return control;
  return (
    <label
      className={cx(
        'inline-flex items-center gap-2.5',
        disabled ? 'cursor-not-allowed text-fg-disabled' : 'cursor-pointer text-fg',
        className,
      )}
    >
      {control}
      <span>{label}</span>
    </label>
  );
}
