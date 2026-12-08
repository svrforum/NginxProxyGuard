import { useRef, type HTMLAttributes, type KeyboardEvent, type ReactNode } from 'react';
import { cx } from './cx';

export interface SegmentedOption<T extends string> {
  value: T;
  label: ReactNode;
  disabled?: boolean;
}

export interface SegmentedControlProps<T extends string>
  extends Omit<HTMLAttributes<HTMLDivElement>, 'onChange' | 'role'> {
  options: ReadonlyArray<SegmentedOption<T>>;
  value: T;
  onChange: (value: T) => void;
  /** Segment height 24 / 32 px (track 32 / 40). Default `md`. */
  size?: 'sm' | 'md';
  /** Stretch to the container width. */
  block?: boolean;
  disabled?: boolean;
}

/**
 * One-of-n choice as a radiogroup. Give it aria-label or aria-labelledby
 * (Field with `group` does this). Arrow keys, Home and End move the selection.
 * Long labels wrap inside their segment instead of overflowing.
 */
export function SegmentedControl<T extends string>({
  options,
  value,
  onChange,
  size = 'md',
  block = false,
  disabled = false,
  className,
  ...rest
}: SegmentedControlProps<T>) {
  const refs = useRef<Array<HTMLButtonElement | null>>([]);
  const enabled = options.map((o) => !disabled && !o.disabled);
  const selectedIndex = options.findIndex((o) => o.value === value);
  const tabStop = selectedIndex >= 0 && enabled[selectedIndex] ? selectedIndex : enabled.indexOf(true);

  const move = (from: number, step: 1 | -1) => {
    for (let n = 1; n <= options.length; n++) {
      const i = (from + step * n + options.length) % options.length;
      if (enabled[i]) return i;
    }
    return from;
  };

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const current = refs.current.findIndex((el) => el === document.activeElement);
    if (current < 0) return;
    let next = -1;
    if (e.key === 'ArrowRight' || e.key === 'ArrowDown') next = move(current, 1);
    else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') next = move(current, -1);
    else if (e.key === 'Home') next = enabled.indexOf(true);
    else if (e.key === 'End') next = enabled.lastIndexOf(true);
    if (next < 0) return;
    e.preventDefault();
    refs.current[next]?.focus();
    if (options[next].value !== value) onChange(options[next].value);
  };

  const sm = size === 'sm';
  return (
    <div
      {...rest}
      role="radiogroup"
      aria-disabled={disabled || undefined}
      onKeyDown={onKeyDown}
      className={cx(
        // Not block: keep its own width even inside a stretching flex column.
        block ? 'grid' : 'inline-grid w-max',
        'max-w-full auto-cols-[minmax(0,1fr)] grid-flow-col bg-well p-1',
        sm ? 'rounded-[10px]' : 'rounded-control',
        className,
      )}
    >
      {options.map((o, i) => {
        const selected = i === selectedIndex;
        return (
          <button
            key={o.value}
            ref={(el) => {
              refs.current[i] = el;
            }}
            type="button"
            role="radio"
            aria-checked={selected}
            tabIndex={i === tabStop ? 0 : -1}
            disabled={!enabled[i]}
            onClick={() => {
              if (!selected) onChange(o.value);
            }}
            className={cx(
              'min-w-0 text-center leading-[1.2] break-keep text-balance transition-[background-color,color] duration-150 ease-out',
              sm ? 'min-h-6 rounded-badge px-2.5 py-1 text-[0.8125rem]' : 'min-h-8 rounded-control-sm px-3.5 py-1.5 text-sm',
              selected
                ? 'bg-[var(--seg-thumb)] font-semibold text-fg shadow-thumb'
                : 'font-medium text-fg-muted enabled:hover:text-fg',
              'disabled:cursor-not-allowed disabled:text-fg-disabled',
            )}
          >
            {o.label}
          </button>
        );
      })}
    </div>
  );
}
