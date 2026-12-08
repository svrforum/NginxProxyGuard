import type { ComponentPropsWithRef, ReactNode } from 'react';
import { cx } from './cx';
import { buttonClasses, type ButtonSize, type ButtonVariant } from './buttonStyles';
import { Spinner } from './Spinner';

export interface ButtonProps extends ComponentPropsWithRef<'button'> {
  /** Default `secondary`. Use one `primary` per view; `dangerSolid` only to confirm a destructive dialog. */
  variant?: ButtonVariant;
  /** 32 / 40 / 48 px. Default `md`. */
  size?: ButtonSize;
  /** Shows a spinner in place of the leading icon and disables the button. */
  loading?: boolean;
  leadingIcon?: ReactNode;
  trailingIcon?: ReactNode;
  /** Full width. */
  block?: boolean;
}

const iconSlot = 'inline-flex shrink-0 [&>svg]:size-[18px]';

export function Button({
  variant = 'secondary',
  size = 'md',
  loading = false,
  leadingIcon,
  trailingIcon,
  block = false,
  type = 'button',
  disabled,
  className,
  children,
  ...rest
}: ButtonProps) {
  const lead = loading ? <Spinner size={16} /> : leadingIcon;
  return (
    <button
      {...rest}
      type={type}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      className={cx(buttonClasses({ variant, size, leading: Boolean(lead), block }), className)}
    >
      {lead && (
        <span aria-hidden="true" className={iconSlot}>
          {lead}
        </span>
      )}
      {children}
      {trailingIcon && (
        <span aria-hidden="true" className={iconSlot}>
          {trailingIcon}
        </span>
      )}
    </button>
  );
}
