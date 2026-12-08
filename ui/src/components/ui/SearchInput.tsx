import { useRef } from 'react';
import { cx } from './cx';
import { mergeRefs } from './mergeRefs';
import { IconSearch, IconX } from './icons';
import { Input, type InputProps } from './Input';

type ClearProps =
  | { /** Shows a clear button while there is a value. */ onClear: () => void; /** Accessible name of the clear button (translated). */ clearLabel: string }
  | { onClear?: undefined; clearLabel?: undefined };

export type SearchInputProps = Omit<InputProps, 'type'> &
  ClearProps & {
    /** Classes for the input itself; `className` goes on the wrapper (set the width there). */
    inputClassName?: string;
  };

/** Input with a leading search icon and an optional clear button. Give it a label or aria-label. */
export function SearchInput({
  onClear,
  clearLabel,
  className,
  inputClassName,
  size = 'md',
  ref,
  ...rest
}: SearchInputProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  const hasValue = rest.value !== undefined ? String(rest.value) !== '' : true;
  const showClear = Boolean(onClear) && hasValue && !rest.disabled && !rest.readOnly;
  const sm = size === 'sm';
  return (
    <div className={cx('relative min-w-0', className)}>
      <IconSearch
        size={sm ? 16 : 18}
        className={cx(
          'pointer-events-none absolute top-1/2 -translate-y-1/2 text-fg-subtle',
          sm ? 'start-2.5' : 'start-3',
        )}
      />
      <Input
        {...rest}
        ref={mergeRefs(inputRef, ref)}
        type="search"
        size={size}
        className={cx(
          '[&::-webkit-search-cancel-button]:appearance-none',
          sm ? 'ps-8' : 'ps-[38px]',
          showClear && (sm ? 'pe-8' : 'pe-10'),
          inputClassName,
        )}
      />
      {showClear && (
        <button
          type="button"
          aria-label={clearLabel}
          onClick={() => {
            onClear?.();
            inputRef.current?.focus();
          }}
          className={cx(
            'absolute top-1/2 grid -translate-y-1/2 place-items-center rounded-control-sm text-fg-subtle',
            'transition-[background-color,color] duration-150 ease-out hover:bg-hover hover:text-fg',
            sm ? 'end-1 size-6' : 'end-1.5 size-7',
          )}
        >
          <IconX size={sm ? 14 : 16} />
        </button>
      )}
    </div>
  );
}
