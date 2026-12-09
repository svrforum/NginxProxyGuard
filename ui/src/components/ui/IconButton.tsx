import type { ComponentPropsWithRef, ReactNode } from 'react';
import { cx } from './cx';
import { buttonClasses, type ButtonSize, type ButtonVariant } from './buttonStyles';
import { Spinner } from './Spinner';

export interface IconButtonProps extends Omit<ComponentPropsWithRef<'button'>, 'aria-label' | 'children'> {
  /** Required: the button has no visible text. Pass a translated string. */
  'aria-label': string;
  icon: ReactNode;
  /** Default `secondary`. */
  variant?: ButtonVariant;
  /** 32 / 40 / 48 px square. Default `md`. */
  size?: ButtonSize;
  loading?: boolean;
}

export function IconButton({
  icon,
  variant = 'secondary',
  size = 'md',
  loading = false,
  type = 'button',
  disabled,
  className,
  ...rest
}: IconButtonProps) {
  return (
    <button
      {...rest}
      type={type}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      className={cx(
        buttonClasses({ variant, size, iconOnly: true }),
        // A finger gets a 40x40 target; the 32px button is drawn and laid out as before
        // (5px: the pseudo-element starts inside the 1px border).
        size === 'sm' && 'relative pointer-coarse:before:absolute pointer-coarse:before:-inset-[5px]',
        className,
      )}
    >
      <span aria-hidden="true" className="inline-flex shrink-0 [&>svg]:size-[18px]">
        {loading ? <Spinner size={16} /> : icon}
      </span>
    </button>
  );
}
