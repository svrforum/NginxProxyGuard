import type { ComponentPropsWithRef } from 'react';
import { cx } from './cx';

export interface BrandMarkProps extends Omit<ComponentPropsWithRef<'img'>, 'src' | 'width' | 'height'> {
  /** Width and height in px. Default 32. */
  size?: number;
}

/**
 * The product logo. The single place that references the logo file: when the
 * new logo lands, only this component changes. Pass alt="" when the product
 * name is written next to it.
 */
export function BrandMark({ size = 32, alt = 'NPG Logo', className, ...rest }: BrandMarkProps) {
  return (
    <img
      {...rest}
      src="/favicon.ico"
      alt={alt}
      width={size}
      height={size}
      className={cx('shrink-0 rounded-[20%]', className)}
    />
  );
}
