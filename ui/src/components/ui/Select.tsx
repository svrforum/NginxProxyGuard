import type { ComponentPropsWithRef } from 'react';
import { cx } from './cx';
import { fieldClasses, isInvalid, type FieldSize } from './fieldStyles';

export interface SelectProps extends Omit<ComponentPropsWithRef<'select'>, 'size'> {
  size?: FieldSize;
  invalid?: boolean;
}

/** Native <select> with the reference chevron. Options are plain <option> children. */
export function Select({ size = 'md', invalid, className, ...rest }: SelectProps) {
  const bad = isInvalid(invalid, rest['aria-invalid']);
  return (
    <select
      {...rest}
      aria-invalid={bad || undefined}
      className={cx(fieldClasses(size, bad), 'select-chevron appearance-none pe-9', className)}
    />
  );
}
