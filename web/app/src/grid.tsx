// Wiederverwendbares Datengitter: Suche, Filter je Spalte, Sortierung,
// Gruppierung, Spaltenauswahl, Auswahl mehrerer Zeilen und CSV-Export.
// Ab 150 Zeilen werden nur die sichtbaren Zeilen gerendert (virtualisiert).
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  flexRender, getCoreRowModel, getExpandedRowModel, getFilteredRowModel, getGroupedRowModel, getSortedRowModel, useReactTable,
  type ColumnDef, type ColumnFiltersState, type ExpandedState, type GroupingState, type Row, type RowData, type RowSelectionState,
  type SortingState, type VisibilityState,
} from "@tanstack/react-table";
import { useVirtualizer } from "@tanstack/react-virtual";
import { ChevronDown, ChevronRight, Columns3, Download, Search, X } from "lucide-react";

declare module "@tanstack/react-table" {
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  interface ColumnMeta<TData extends RowData, TValue> {
    label?: string;                                   // Name in Spaltenauswahl, Gruppierung und CSV
    filter?: "text" | "select";                       // Art des Spaltenfilters (ohne Angabe: keiner)
    options?: { value: string; label: string }[];     // Werte für filter "select"
    csv?: (row: TData) => string | number;            // Wert für den CSV-Export (sonst getValue)
    groupLabel?: (value: unknown) => string;          // Anzeige der Gruppenüberschrift
    width?: number;
  }
}

export interface GridProps<T> {
  id: string;                         // Schlüssel für gespeicherte Ansicht (Spalten, Sortierung, Gruppierung)
  data: T[];
  columns: ColumnDef<T, any>[];
  getRowId: (row: T) => string;
  selectable?: boolean;
  toolbar?: (selected: T[], clear: () => void) => ReactNode;
  initialSort?: SortingState;
  initialHidden?: string[];
  empty?: ReactNode;
  csvName?: string;
  height?: string;                    // maximale Höhe des Scrollbereichs
}

const VIRTUAL_FROM = 150;

function loadView(id: string): { sorting?: SortingState; visibility?: VisibilityState; grouping?: GroupingState } {
  try { return JSON.parse(localStorage.getItem("grid:" + id) || "{}"); } catch { return {}; }
}

export function DataGrid<T>({ id, data, columns, getRowId, selectable, toolbar, initialSort = [], initialHidden = [], empty, csvName, height = "calc(100vh - 290px)" }: GridProps<T>) {
  const saved = useMemo(() => loadView(id), [id]);
  const [sorting, setSorting] = useState<SortingState>(saved.sorting ?? initialSort);
  const [visibility, setVisibility] = useState<VisibilityState>(saved.visibility ?? Object.fromEntries(initialHidden.map((c) => [c, false])));
  const [grouping, setGrouping] = useState<GroupingState>(saved.grouping ?? []);
  const [filters, setFilters] = useState<ColumnFiltersState>([]);
  const [globalFilter, setGlobalFilter] = useState("");
  const [selection, setSelection] = useState<RowSelectionState>({});
  const [expanded, setExpanded] = useState<ExpandedState>(true);

  useEffect(() => {
    try { localStorage.setItem("grid:" + id, JSON.stringify({ sorting, visibility, grouping })); } catch { /* Speicher nicht verfügbar */ }
  }, [id, sorting, visibility, grouping]);

  const allColumns = useMemo<ColumnDef<T, any>[]>(() => {
    if (!selectable) return columns;
    const sel: ColumnDef<T, any> = {
      id: "_select", enableSorting: false, enableHiding: false, enableGrouping: false, size: 36,
      header: ({ table }) => (
        <input type="checkbox" aria-label="Alle auswählen" checked={table.getIsAllRowsSelected()}
          ref={(el) => { if (el) el.indeterminate = table.getIsSomeRowsSelected(); }}
          onChange={table.getToggleAllRowsSelectedHandler()} />
      ),
      cell: ({ row }) => row.getCanSelect() ? <input type="checkbox" aria-label="Auswählen" checked={row.getIsSelected()} onChange={row.getToggleSelectedHandler()} /> : null,
    };
    return [sel, ...columns];
  }, [columns, selectable]);

  const table = useReactTable({
    data, columns: allColumns, getRowId: (r) => getRowId(r),
    state: { sorting, columnVisibility: visibility, grouping, columnFilters: filters, globalFilter, rowSelection: selection, expanded },
    onSortingChange: setSorting, onColumnVisibilityChange: setVisibility, onGroupingChange: setGrouping,
    onColumnFiltersChange: setFilters, onGlobalFilterChange: setGlobalFilter, onRowSelectionChange: setSelection, onExpandedChange: setExpanded,
    getCoreRowModel: getCoreRowModel(), getSortedRowModel: getSortedRowModel(), getFilteredRowModel: getFilteredRowModel(),
    getGroupedRowModel: getGroupedRowModel(), getExpandedRowModel: getExpandedRowModel(),
    enableRowSelection: (r) => !r.getIsGrouped(), globalFilterFn: "includesString", groupedColumnMode: false, autoResetExpanded: false,
  });

  const rows = table.getRowModel().rows;
  const leafCount = table.getFilteredRowModel().rows.length;
  const selected = table.getSelectedRowModel().flatRows.map((r) => r.original);
  const scrollRef = useRef<HTMLDivElement>(null);
  const virtual = rows.length >= VIRTUAL_FROM;
  const virtualizer = useVirtualizer({ count: rows.length, getScrollElement: () => scrollRef.current, estimateSize: () => 37, overscan: 12, enabled: virtual });
  const items = virtual ? virtualizer.getVirtualItems() : [];
  const first = items[0], last = items[items.length - 1];
  const padTop = virtual && first ? first.start : 0;
  const padBottom = virtual && last ? virtualizer.getTotalSize() - last.end : 0;
  const visibleRows: Row<T>[] = virtual ? items.map((i) => rows[i.index]).filter((r): r is Row<T> => !!r) : rows;
  const colCount = table.getVisibleLeafColumns().length;
  const groupable = table.getAllLeafColumns().filter((c) => c.getCanGroup() && c.columnDef.meta?.label);
  const hasFilterRow = table.getVisibleLeafColumns().some((c) => c.columnDef.meta?.filter);
  const activeFilters = filters.length + (globalFilter ? 1 : 0);

  function exportCsv() {
    const cols = table.getVisibleLeafColumns().filter((c) => c.id !== "_select");
    const esc = (v: unknown) => { const s = v == null ? "" : String(v); return /[;"\n\r]/.test(s) ? `"${s.replaceAll('"', '""')}"` : s; };
    const lines = [cols.map((c) => esc(c.columnDef.meta?.label ?? c.id)).join(";")];
    for (const r of table.getFilteredRowModel().rows) {
      lines.push(cols.map((c) => esc(c.columnDef.meta?.csv ? c.columnDef.meta.csv(r.original) : r.getValue(c.id))).join(";"));
    }
    // BOM, damit Excel (deutsch) Umlaute und Semikolon richtig erkennt
    const blob = new Blob(["﻿" + lines.join("\r\n")], { type: "text/csv;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${csvName ?? id}-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }

  return (
    <div className="grid">
      <div className="grid-toolbar">
        <label className="search">
          <Search size={15} />
          <input type="search" placeholder="Suchen …" aria-label="Suchen" value={globalFilter} onChange={(e) => setGlobalFilter(e.target.value)} />
        </label>
        {groupable.length > 0 && (
          <select aria-label="Gruppieren nach" value={grouping[0] ?? ""} onChange={(e) => { setGrouping(e.target.value ? [e.target.value] : []); setExpanded(true); }}>
            <option value="">Keine Gruppierung</option>
            {groupable.map((c) => <option key={c.id} value={c.id}>Gruppieren: {c.columnDef.meta?.label}</option>)}
          </select>
        )}
        <details className="menu">
          <summary className="button"><Columns3 size={15} /> Spalten</summary>
          <div className="menu-body">
            {table.getAllLeafColumns().filter((c) => c.getCanHide()).map((c) => (
              <label key={c.id} className="check"><input type="checkbox" checked={c.getIsVisible()} onChange={c.getToggleVisibilityHandler()} /> {c.columnDef.meta?.label ?? c.id}</label>
            ))}
          </div>
        </details>
        <button type="button" onClick={exportCsv} title="Gefilterte Zeilen als CSV (Excel) speichern"><Download size={15} /> CSV</button>
        {activeFilters > 0 && <button type="button" className="ghost" onClick={() => { setFilters([]); setGlobalFilter(""); }}><X size={15} /> Filter zurücksetzen</button>}
        <span className="grow" />
        <span className="muted grid-count">{leafCount === data.length ? `${data.length} Einträge` : `${leafCount} von ${data.length}`}</span>
      </div>
      {selectable && selected.length > 0 && toolbar && (
        <div className="grid-selection">
          <strong>{selected.length} ausgewählt</strong>
          {toolbar(selected, () => setSelection({}))}
          <button type="button" className="ghost" onClick={() => setSelection({})}>Auswahl aufheben</button>
        </div>
      )}
      <div className="grid-scroll" ref={scrollRef} style={{ maxHeight: height }}>
        <table className="table grid-table">
          <thead>
            {table.getHeaderGroups().map((hg) => (
              <tr key={hg.id}>
                {hg.headers.map((h) => {
                  const sort = h.column.getIsSorted();
                  return (
                    <th key={h.id} style={h.column.columnDef.meta?.width ? { width: h.column.columnDef.meta.width } : undefined}
                      aria-sort={sort === "asc" ? "ascending" : sort === "desc" ? "descending" : undefined}>
                      {h.isPlaceholder ? null : h.column.getCanSort() ? (
                        <button type="button" className="th-sort" onClick={h.column.getToggleSortingHandler()}>
                          {flexRender(h.column.columnDef.header, h.getContext())}
                          <span className="sort-mark">{sort === "asc" ? "▲" : sort === "desc" ? "▼" : ""}</span>
                        </button>
                      ) : flexRender(h.column.columnDef.header, h.getContext())}
                    </th>
                  );
                })}
              </tr>
            ))}
            {hasFilterRow && (
              <tr className="filter-row">
                {table.getVisibleLeafColumns().map((c) => {
                  const m = c.columnDef.meta;
                  const v = (c.getFilterValue() as string) ?? "";
                  return (
                    <th key={c.id}>
                      {m?.filter === "text" && <input aria-label={`Filter ${m.label ?? c.id}`} value={v} placeholder="Filter" onChange={(e) => c.setFilterValue(e.target.value || undefined)} />}
                      {m?.filter === "select" && (
                        <select aria-label={`Filter ${m.label ?? c.id}`} value={v} onChange={(e) => c.setFilterValue(e.target.value || undefined)}>
                          <option value="">alle</option>
                          {m.options?.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
                        </select>
                      )}
                    </th>
                  );
                })}
              </tr>
            )}
          </thead>
          <tbody>
            {padTop > 0 && <tr aria-hidden><td colSpan={colCount} style={{ height: padTop, padding: 0, border: 0 }} /></tr>}
            {visibleRows.map((row) => row.getIsGrouped() ? (
              <tr key={row.id} className="group-row">
                <td colSpan={colCount}>
                  <button type="button" className="link" onClick={row.getToggleExpandedHandler()}>
                    {row.getIsExpanded() ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
                    {groupTitle(row, table.getColumn(row.groupingColumnId!)?.columnDef.meta)}
                  </button>
                  <span className="muted"> · {row.subRows.length}</span>
                </td>
              </tr>
            ) : (
              <tr key={row.id} className={`grid-row${row.getIsSelected() ? " selected" : ""}`}>
                {row.getVisibleCells().map((cell) => <td key={cell.id}>{flexRender(cell.column.columnDef.cell, cell.getContext())}</td>)}
              </tr>
            ))}
            {padBottom > 0 && <tr aria-hidden><td colSpan={colCount} style={{ height: padBottom, padding: 0, border: 0 }} /></tr>}
          </tbody>
        </table>
        {rows.length === 0 && <div className="empty">{data.length && activeFilters ? "Keine Treffer für die Filter." : empty ?? "Keine Einträge."}</div>}
      </div>
    </div>
  );
}

function groupTitle<T>(row: Row<T>, meta?: { groupLabel?: (v: unknown) => string; label?: string }) {
  const v = row.groupingValue;
  const text = meta?.groupLabel ? meta.groupLabel(v) : v == null || v === "" ? "(leer)" : String(v);
  return <strong>{meta?.label ? `${meta.label}: ` : ""}{text}</strong>;
}
