import { cloneElement, isValidElement, useId, type HTMLAttributes, type ReactElement, type ReactNode } from 'react';
import { cx } from './cx';

/** Props Field hands to its control. */
export interface FieldControlProps {
  id?: string;
  'aria-labelledby'?: string;
  'aria-describedby'?: string;
  'aria-invalid'?: true;
}

export interface FieldProps extends Omit<HTMLAttributes<HTMLDivElement>, 'children'> {
  label?: ReactNode;
  hint?: ReactNode;
  /** Error text. Also marks the control invalid (aria-invalid + danger border). */
  error?: ReactNode;
  /** id of the control. Generated when omitted. */
  htmlFor?: string;
  /**
   * The control is a group (SegmentedControl, radio cards): the label renders
   * as text and the control gets aria-labelledby instead of an id.
   */
  group?: boolean;
  /** One control element (its props are merged), or a function receiving the props to spread. */
  children: ReactElement | ((control: FieldControlProps) => ReactNode);
}

export function Field({ label, hint, error, htmlFor, group = false, className, children, ...rest }: FieldProps) {
  const autoId = useId();
  const element = isValidElement<Record<string, unknown>>(children) ? children : null;
  const ownId = typeof element?.props.id === 'string' ? element.props.id : undefined;
  const controlId = htmlFor ?? ownId ?? `${autoId}control`;
  const labelId = `${autoId}label`;
  const hintId = `${autoId}hint`;
  const errorId = `${autoId}error`;

  const describedBy = [hint ? hintId : null, error ? errorId : null].filter(Boolean).join(' ') || undefined;
  const control: FieldControlProps = {
    ...(group ? { 'aria-labelledby': label ? labelId : undefined } : { id: controlId }),
    'aria-describedby': describedBy,
    'aria-invalid': error ? true : undefined,
  };

  let rendered: ReactNode;
  if (typeof children === 'function') {
    rendered = children(control);
  } else if (element) {
    const own = element.props;
    const ownDescribedBy = typeof own['aria-describedby'] === 'string' ? own['aria-describedby'] : undefined;
    rendered = cloneElement(element, {
      ...control,
      'aria-describedby': [ownDescribedBy, describedBy].filter(Boolean).join(' ') || undefined,
      'aria-invalid': (own['aria-invalid'] as boolean | undefined) ?? control['aria-invalid'],
    });
  }

  const labelClass = 'text-label text-fg-muted';
  return (
    <div {...rest} className={cx('flex min-w-0 flex-col gap-1.5', className)}>
      {label &&
        (group ? (
          <span id={labelId} className={labelClass}>
            {label}
          </span>
        ) : (
          <label id={labelId} htmlFor={controlId} className={labelClass}>
            {label}
          </label>
        ))}
      {rendered}
      {hint && (
        <p id={hintId} className="text-caption text-fg-subtle">
          {hint}
        </p>
      )}
      {error && (
        <p id={errorId} className="text-caption text-danger">
          {error}
        </p>
      )}
    </div>
  );
}
