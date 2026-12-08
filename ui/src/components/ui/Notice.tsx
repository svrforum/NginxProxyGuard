import type { ComponentPropsWithRef, ReactNode } from 'react';
import { cx } from './cx';
import { IconAlert, IconCheckCircle, IconInfo } from './icons';

export type NoticeTone = 'info' | 'warning' | 'danger' | 'success';

export interface NoticeProps extends ComponentPropsWithRef<'div'> {
  /** Default `info`. */
  tone?: NoticeTone;
  /** Replaces the tone's default icon. */
  icon?: ReactNode;
  /** Small button or link on the right. */
  action?: ReactNode;
}

const tones: Record<NoticeTone, string> = {
  info: 'bg-accent-subtle text-accent',
  warning: 'bg-warning-subtle text-warning',
  danger: 'bg-danger-subtle text-danger',
  success: 'bg-success-subtle text-success',
};

const defaultIcons: Record<NoticeTone, ReactNode> = {
  info: <IconInfo />,
  warning: <IconAlert />,
  danger: <IconAlert />,
  success: <IconCheckCircle />,
};

/** Tinted message block, no border. Add role="alert"/"status" yourself when it appears in response to an action. */
export function Notice({ tone = 'info', icon, action, className, children, ...rest }: NoticeProps) {
  return (
    <div {...rest} className={cx('flex gap-2.5 rounded-control px-3.5 py-3 text-sm leading-normal', tones[tone], className)}>
      <span aria-hidden="true" className="mt-px inline-flex shrink-0 [&>svg]:size-[18px]">
        {icon ?? defaultIcons[tone]}
      </span>
      <div className="min-w-0 flex-1">{children}</div>
      {action && <div className="shrink-0 self-center">{action}</div>}
    </div>
  );
}
