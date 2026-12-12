import type { ComponentPropsWithRef } from 'react';
import { cx } from './cx';
import { fieldClasses, isInvalid, type FieldSize } from './fieldStyles';

export interface SelectProps extends Omit<ComponentPropsWithRef<'select'>, 'size'> {
  size?: FieldSize;
  invalid?: boolean;
}

/*
 * A finger gets a 40px-tall target from the 32px `sm` select, which is still
 * drawn and laid out at 32px: a <select> has no ::before to stretch, so the
 * box itself grows 4px up and down into transparent borders (negative margins
 * give the room back), the fill stops at the padding box, and the 1px edge is
 * an inset shadow there. The 8px/12px radius leaves the visible corner at 8px,
 * padding and chevron move by the 1px side border they lost, and the focus
 * ring is drawn inside the edge (an outline would ring the taller box).
 */
const coarseSm = [
  'pointer-coarse:-my-1 pointer-coarse:h-10 pointer-coarse:rounded-[8px/12px] pointer-coarse:bg-clip-padding',
  'pointer-coarse:border-x-0 pointer-coarse:border-y-4 pointer-coarse:border-transparent!',
  'pointer-coarse:ps-[13px] pointer-coarse:pe-[37px] pointer-coarse:[background-position:right_13px_center]',
  'pointer-coarse:disabled:shadow-[inset_0_0_0_1px_var(--border-subtle)]',
  'pointer-coarse:focus-visible:outline-hidden pointer-coarse:focus-visible:shadow-[inset_0_0_0_2px_var(--focus-ring)]',
].join(' ');
const coarseEdge = {
  normal: 'pointer-coarse:shadow-[inset_0_0_0_1px_var(--border-control)]',
  invalid: 'pointer-coarse:shadow-[inset_0_0_0_1px_var(--border-danger)]',
};

/** Native <select> with the reference chevron. Options are plain <option> children. */
export function Select({ size = 'md', invalid, className, ...rest }: SelectProps) {
  const bad = isInvalid(invalid, rest['aria-invalid']);
  return (
    <select
      {...rest}
      aria-invalid={bad || undefined}
      className={cx(
        fieldClasses(size, bad),
        'select-chevron appearance-none pe-9',
        size === 'sm' && cx(coarseSm, bad ? coarseEdge.invalid : coarseEdge.normal),
        className,
      )}
    />
  );
}
