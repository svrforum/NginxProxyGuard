import { cx } from './cx';

export type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger' | 'dangerSolid';
export type ButtonSize = 'sm' | 'md' | 'lg';

const base =
  'inline-flex shrink-0 items-center justify-center gap-1.5 whitespace-nowrap border border-transparent font-semibold leading-none ' +
  'transition-[background-color,scale,filter] duration-150 ease-out motion-safe:enabled:active:scale-[.96] ' +
  'disabled:cursor-not-allowed disabled:bg-control disabled:text-fg-disabled';

const variants: Record<ButtonVariant, string> = {
  primary: 'bg-accent text-on-accent enabled:hover:bg-accent-hover',
  secondary: 'bg-control text-fg enabled:hover:bg-control-hover',
  ghost: 'bg-transparent text-fg-muted enabled:hover:bg-hover',
  danger: 'bg-danger-subtle text-danger enabled:hover:brightness-[.97]',
  // Only as the confirming action of a destructive dialog. White on danger is 4.7:1.
  dangerSolid: 'bg-danger text-on-accent enabled:hover:brightness-95',
};

const sizes: Record<ButtonSize, { box: string; text: string; icon: string; lead: string }> = {
  sm: { box: 'h-8 rounded-control-sm', text: 'px-3 text-[0.8125rem]', icon: 'w-8 px-0 text-[0.8125rem]', lead: 'ps-2.5' },
  md: { box: 'h-10 rounded-control', text: 'px-4 text-[0.9375rem]', icon: 'w-10 px-0 text-[0.9375rem]', lead: 'ps-3.5' },
  lg: { box: 'h-12 rounded-control', text: 'px-5 text-base', icon: 'w-12 px-0 text-base', lead: 'ps-[18px]' },
};

export interface ButtonClassOptions {
  variant?: ButtonVariant;
  size?: ButtonSize;
  /** Square button holding only an icon. */
  iconOnly?: boolean;
  /** A leading icon sits 2px closer to the edge (optical balance). */
  leading?: boolean;
  block?: boolean;
}

/** Class list shared by Button, IconButton and the page buttons in Pagination. */
export function buttonClasses({
  variant = 'secondary',
  size = 'md',
  iconOnly = false,
  leading = false,
  block = false,
}: ButtonClassOptions = {}): string {
  const s = sizes[size];
  return cx(
    base,
    variants[variant],
    s.box,
    iconOnly ? s.icon : s.text,
    !iconOnly && leading && s.lead,
    block && 'w-full',
  );
}
