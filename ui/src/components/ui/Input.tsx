import type { ComponentPropsWithRef } from 'react';
import { cx } from './cx';
import { fieldClasses, isInvalid, type FieldSize } from './fieldStyles';

export interface InputProps extends Omit<ComponentPropsWithRef<'input'>, 'size'> {
  /** 32 / 40 px. Default `md`. */
  size?: FieldSize;
  /** Danger border and aria-invalid. Field sets this for you when it has an error. */
  invalid?: boolean;
}

export function Input({ size = 'md', invalid, className, ...rest }: InputProps) {
  const bad = isInvalid(invalid, rest['aria-invalid']);
  return (
    <input {...rest} aria-invalid={bad || undefined} className={cx(fieldClasses(size, bad), className)} />
  );
}
