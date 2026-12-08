import { useCallback, useEffect, useState } from 'react';

export type AccessColumnKey =
  | 'time'
  | 'host'
  | 'ip'
  | 'country'
  | 'method'
  | 'uri'
  | 'status'
  | 'block'
  | 'size'
  | 'responseTime'
  | 'upstream'
  | 'userAgent';

export const ACCESS_COLUMN_ORDER: AccessColumnKey[] = [
  'time', 'host', 'ip', 'country', 'method', 'uri', 'status', 'block', 'size', 'responseTime', 'upstream', 'userAgent',
];

// Columns that cannot be hidden. `time` anchors the row visually and `uri` carries
// the primary content — removing either leaves a table that's hard to scan.
export const REQUIRED_ACCESS_COLUMNS: ReadonlySet<AccessColumnKey> = new Set(['time', 'uri']);

// Columns shown out of the box: the ones that fit the 1280px layout next to a
// readable path. User-Agent, response size and the backend server are one click
// away in the column chooser and always in the detail dialog.
const OPT_IN_ACCESS_COLUMNS: ReadonlySet<AccessColumnKey> = new Set(['userAgent', 'size', 'upstream']);
const DEFAULT_VISIBLE_ACCESS_COLUMNS: ReadonlySet<AccessColumnKey> = new Set(
  ACCESS_COLUMN_ORDER.filter((k) => !OPT_IN_ACCESS_COLUMNS.has(k)),
);

// The hook saves the visible set on first load, so a browser that never used the
// chooser holds the previous default (everything but User-Agent). That list means
// "no choice made" and gets today's default; any other list is the user's own.
const PREVIOUS_DEFAULT_ACCESS_COLUMNS = ACCESS_COLUMN_ORDER.filter((k) => k !== 'userAgent');
const isPreviousDefault = (keys: readonly string[]) =>
  keys.length === PREVIOUS_DEFAULT_ACCESS_COLUMNS.length &&
  PREVIOUS_DEFAULT_ACCESS_COLUMNS.every((k) => keys.includes(k));

const STORAGE_KEY_PREFIX = 'npg_log_columns_';

function storageKey(logType: string): string {
  return `${STORAGE_KEY_PREFIX}${logType}`;
}

function loadVisibility(
  logType: string,
  allColumns: readonly AccessColumnKey[],
  defaults: ReadonlySet<AccessColumnKey>,
): Set<AccessColumnKey> {
  try {
    const raw = localStorage.getItem(storageKey(logType));
    if (!raw) return new Set(defaults);
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return new Set(defaults);
    const valid = parsed.filter((k): k is AccessColumnKey =>
      typeof k === 'string' && (allColumns as readonly string[]).includes(k),
    );
    if (isPreviousDefault(valid)) return new Set(defaults);
    // Required columns are always visible regardless of what's persisted.
    REQUIRED_ACCESS_COLUMNS.forEach((k) => valid.push(k));
    return new Set(valid);
  } catch {
    return new Set(defaults);
  }
}

export function useAccessColumnVisibility() {
  const [visible, setVisible] = useState<Set<AccessColumnKey>>(() =>
    loadVisibility('access', ACCESS_COLUMN_ORDER, DEFAULT_VISIBLE_ACCESS_COLUMNS),
  );

  useEffect(() => {
    try {
      localStorage.setItem(storageKey('access'), JSON.stringify([...visible]));
    } catch {
      // localStorage may be unavailable (e.g. private mode); the toggle still works
      // for the current session, just not persisted. No user-visible error needed.
    }
  }, [visible]);

  const toggle = useCallback((key: AccessColumnKey) => {
    if (REQUIRED_ACCESS_COLUMNS.has(key)) return;
    setVisible((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }, []);

  const reset = useCallback(() => {
    setVisible(new Set(DEFAULT_VISIBLE_ACCESS_COLUMNS));
  }, []);

  return { visible, toggle, reset };
}
