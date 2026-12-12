import type { ComponentPropsWithRef } from 'react';
import { cx } from './cx';
import { fieldClasses, isInvalid, type FieldSize } from './fieldStyles';

export interface TextareaProps extends ComponentPropsWithRef<'textarea'> {
  size?: FieldSize;
  invalid?: boolean;
}

export function Textarea({ size = 'md', invalid, className, rows = 4, ...rest }: TextareaProps) {
  const bad = isInvalid(invalid, rest['aria-invalid']);
  return (
    <textarea
      {...rest}
      rows={rows}
      aria-invalid={bad || undefined}
      className={cx(fieldClasses(size, bad, true), 'resize-y leading-[1.5]', className)}
    />
  );
}
