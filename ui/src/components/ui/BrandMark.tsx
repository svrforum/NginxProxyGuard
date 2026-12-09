import type { ComponentPropsWithRef } from 'react';
import { cx } from './cx';

export interface BrandMarkProps extends Omit<ComponentPropsWithRef<'img'>, 'src' | 'width' | 'height'> {
  /** Width and height in px. Default 32. */
  size?: number;
}

// brand-mark.png: the largest frame of favicon.ico (256×232) at 128 px wide,
// about 20 KB instead of the icon's 245 KB.
const MARK_WIDTH = 128;
const MARK_HEIGHT = 116;

/**
 * The product logo. The single place that references the logo file: when the
 * new logo lands, only this component changes. Pass alt="" when the product
 * name is written next to it. The logo is not square: it is `size` wide and
 * keeps its proportions (the height attribute reserves that box before it loads).
 */
export function BrandMark({ size = 32, alt = 'NPG Logo', className, ...rest }: BrandMarkProps) {
  return (
    <img
      {...rest}
      src="/brand-mark.png"
      alt={alt}
      width={size}
      height={Math.round((size * MARK_HEIGHT) / MARK_WIDTH)}
      className={cx('shrink-0 rounded-[20%] object-contain', className)}
    />
  );
}
