import type { ComponentPropsWithRef } from 'react';
import { cx } from './cx';

export interface DataTableProps extends ComponentPropsWithRef<'table'> {
  /** Many short rows (logs): tighter cells and a hairline between rows instead of a hover tint. */
  dense?: boolean;
  /** Classes for the horizontal scroll wrapper. */
  wrapperClassName?: string;
}

/**
 * Plain <table> styled by role: 14px cells, caption-size header in fg-subtle,
 * no vertical lines. Write ordinary <thead>/<tbody>/<tr>/<th>/<td> inside.
 * Give wide tables a min width (className="min-w-[640px]") so they scroll
 * sideways on a phone instead of crushing a column.
 */
export function DataTable({ dense = false, wrapperClassName, className, ...rest }: DataTableProps) {
  return (
    <div className={cx('min-w-0 overflow-x-auto', wrapperClassName)}>
      <table
        {...rest}
        className={cx(
          'w-full border-collapse text-sm text-fg',
          // :where() keeps these at zero specificity so a class on a cell (text-end, px-0 …) still wins.
          '[:where(&)_th]:px-3 [:where(&)_th]:pt-0 [:where(&)_th]:pb-2.5 [:where(&)_th]:text-start [:where(&)_th]:align-bottom',
          '[:where(&)_th]:text-caption [:where(&)_th]:font-semibold [:where(&)_th]:text-fg-subtle',
          '[:where(&)_td]:px-3 [:where(&)_td]:align-middle',
          dense
            ? '[:where(&)_td]:py-2 [:where(&)_tbody_tr]:border-t [:where(&)_tbody_tr]:border-subtle'
            : '[:where(&)_td]:py-2.5 [:where(&)_tbody_tr]:transition-[background-color] [:where(&)_tbody_tr:hover]:bg-hover ' +
                '[:where(&)_tbody_td:first-child]:rounded-s-control [:where(&)_tbody_td:last-child]:rounded-e-control',
          className,
        )}
      />
    </div>
  );
}
