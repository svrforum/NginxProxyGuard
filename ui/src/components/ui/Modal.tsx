import type { ComponentPropsWithRef, ReactNode } from 'react';
import { cx } from './cx';
import { IconButton } from './IconButton';
import { IconX } from './icons';
import { Tabs, type TabsProps } from './Tabs';

/*
 * Regions for content inside ModalShell. ModalShell itself only draws the
 * panel; these give the header / tabs / body / footer their look. For a long
 * form pass `bodyScroll` to ModalShell: ModalBody is already the scrolling
 * region (min-h-0 flex-1 overflow-y-auto) and the others do not shrink.
 */

type CloseProps =
  | { /** Shows the × button. */ onClose: () => void; /** Accessible name of the × button (translated). */ closeLabel: string }
  | { onClose?: undefined; closeLabel?: undefined };

export type ModalHeaderProps = Omit<ComponentPropsWithRef<'div'>, 'title'> &
  CloseProps & {
    title: ReactNode;
    subtitle?: ReactNode;
    /** id for the title; pass the same value to ModalShell's `labelledById`. */
    titleId?: string;
  };

/** Title (+ subtitle) on the left; children (status, a Switch) and the close button on the right. */
export function ModalHeader({ title, subtitle, titleId, onClose, closeLabel, className, children, ...rest }: ModalHeaderProps) {
  return (
    <div {...rest} className={cx('flex shrink-0 items-center gap-3.5 pt-5 pe-5 pb-2.5 ps-6', className)}>
      <div className="min-w-0 flex-1">
        <h2 id={titleId} className="text-[1.25rem] leading-[1.3] font-bold tracking-[-0.02em] text-fg">
          {title}
        </h2>
        {subtitle && <p className="text-sm break-words text-fg-subtle">{subtitle}</p>}
      </div>
      {children}
      {onClose && <IconButton variant="ghost" aria-label={closeLabel} icon={<IconX />} onClick={onClose} />}
    </div>
  );
}

/** Tabs row under the header. */
export function ModalTabs({ className, ...rest }: TabsProps) {
  return <Tabs {...rest} className={cx('shrink-0 px-3.5', className)} />;
}

export interface ModalBodyProps extends ComponentPropsWithRef<'div'> {
  /**
   * `page` (default): grey body holding Sections 12px apart, as in the host form.
   * `surface`: white body for a simple dialog without Sections.
   */
  variant?: 'page' | 'surface';
}

export function ModalBody({ variant = 'page', className, ...rest }: ModalBodyProps) {
  return (
    <div
      {...rest}
      className={cx(
        'flex min-h-0 flex-1 flex-col overflow-y-auto',
        variant === 'page' ? 'page-scope gap-3 bg-page px-6 py-5' : 'gap-4 px-6 pt-2.5 pb-5',
        className,
      )}
    />
  );
}

/** Right-aligned buttons under a hairline. Put the primary action last. */
export function ModalFooter({ className, ...rest }: ComponentPropsWithRef<'div'>) {
  return (
    <div
      {...rest}
      className={cx('flex shrink-0 flex-wrap items-center justify-end gap-2 border-t border-subtle px-6 py-3.5', className)}
    />
  );
}
