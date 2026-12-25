import React from 'react';

export interface ColumnDef<T> {
  key: string;
  header: string;
  width?: string;
  render: (row: T) => React.ReactNode;
}

interface SecurityTableProps<T> {
  columns: ColumnDef<T>[];
  rows: T[];
  rowKey: (row: T, idx: number) => string;
  onRowClick?: (row: T) => void;
  emptyMessage?: string;
  page?: number;
  pageSize?: number;
  onPageChange?: (nextPage: number) => void;
  totalCount?: number;
  scrollClassName?: string;
}

export function SecurityTable<T>({
  columns,
  rows,
  rowKey,
  onRowClick,
  emptyMessage = 'No matching security records.',
  page,
  pageSize,
  onPageChange,
  totalCount,
  scrollClassName = '',
}: SecurityTableProps<T>) {
  const total = totalCount ?? rows.length;
  const maxPage = pageSize ? Math.max(1, Math.ceil(total / pageSize)) : 1;

  return (
    <div className="w-full">
      <div className={`w-full overflow-x-auto ${scrollClassName}`}>
        <table className="siem-table">
        <thead>
          <tr>
            {columns.map((c) => (
              <th key={c.key} style={c.width ? { width: c.width } : undefined}>
                {c.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.length === 0 ? (
            <tr>
              <td colSpan={columns.length} className="text-center py-6 text-[#858994]">
                {emptyMessage}
              </td>
            </tr>
          ) : (
            rows.map((row, idx) => (
              <tr
                key={rowKey(row, idx)}
                onClick={onRowClick ? () => onRowClick(row) : undefined}
                className={onRowClick ? 'cursor-pointer' : undefined}
              >
                {columns.map((c) => (
                  <td key={c.key}>{c.render(row)}</td>
                ))}
              </tr>
            ))
          )}
        </tbody>
      </table>
      </div>
      {page !== undefined && pageSize !== undefined && onPageChange && total > pageSize && (
        <div className="flex items-center justify-between px-3 py-2 bg-[#1B1E26] border-t border-[#383C45] text-[12px] text-[#858994]">
          <span className="tabular-nums">
            Page {page} of {maxPage} ({total} records)
          </span>
          <div className="flex gap-1.5">
            <button
              type="button"
              disabled={page <= 1}
              onClick={() => onPageChange(page - 1)}
              className="siem-btn siem-btn-secondary py-0.5 px-2 text-[12px]"
            >
              Prev
            </button>
            <button
              type="button"
              disabled={page >= maxPage}
              onClick={() => onPageChange(page + 1)}
              className="siem-btn siem-btn-secondary py-0.5 px-2 text-[12px]"
            >
              Next
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
