import { useCallback, useEffect, useMemo, useState } from 'react';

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

// Columns shown when the user has made no choice. From WIDE_QUERY up the eleven
// fit next to a readable path; below it response size and the backend server
// are off (one click away in the column chooser, always in the detail dialog).
// User-Agent is off at every width.
const WIDE_QUERY = '(min-width: 1536px)';
const WIDE_DEFAULT: readonly AccessColumnKey[] = ACCESS_COLUMN_ORDER.filter((k) => k !== 'userAgent');
const NARROW_DEFAULT: readonly AccessColumnKey[] = WIDE_DEFAULT.filter((k) => k !== 'size' && k !== 'upstream');

const defaultFor = (wide: boolean) => new Set<AccessColumnKey>(wide ? WIDE_DEFAULT : NARROW_DEFAULT);

const isWide = () => typeof window !== 'undefined' && !!window.matchMedia?.(WIDE_QUERY).matches;

// A choice made in the column chooser is saved under CHOICE_KEY and kept at every
// width. LEGACY_KEY is where the hook used to save the visible set, also on first
// load without any choice: the exact eleven there means "no choice made"; any
// other list there was the user's own and still counts as a choice.
const CHOICE_KEY = 'npg_log_columns_access_choice';
const LEGACY_KEY = 'npg_log_columns_access';

function parseColumns(raw: string | null): Set<AccessColumnKey> | null {
  if (!raw) return null;
  const parsed: unknown = JSON.parse(raw);
  if (!Array.isArray(parsed)) return null;
  const valid = parsed.filter((k): k is AccessColumnKey =>
    typeof k === 'string' && (ACCESS_COLUMN_ORDER as readonly string[]).includes(k),
  );
  // Required columns are always visible regardless of what's persisted.
  REQUIRED_ACCESS_COLUMNS.forEach((k) => valid.push(k));
  return new Set(valid);
}

const isLegacyDefault = (cols: Set<AccessColumnKey>) =>
  cols.size === WIDE_DEFAULT.length && WIDE_DEFAULT.every((k) => cols.has(k));

/** The user's saved choice, or null when they have not made one. */
function loadChoice(): Set<AccessColumnKey> | null {
  try {
    const chosen = parseColumns(localStorage.getItem(CHOICE_KEY));
    if (chosen) return chosen;
    const legacy = parseColumns(localStorage.getItem(LEGACY_KEY));
    return legacy && !isLegacyDefault(legacy) ? legacy : null;
  } catch {
    return null;
  }
}

function saveChoice(cols: Set<AccessColumnKey> | null) {
  try {
    if (cols) localStorage.setItem(CHOICE_KEY, JSON.stringify([...cols]));
    else localStorage.removeItem(CHOICE_KEY);
    localStorage.removeItem(LEGACY_KEY);
  } catch {
    // localStorage may be unavailable (e.g. private mode); the toggle still works
    // for the current session, just not persisted. No user-visible error needed.
  }
}

export function useAccessColumnVisibility() {
  const [choice, setChoice] = useState<Set<AccessColumnKey> | null>(loadChoice);
  const [wide, setWide] = useState(isWide);

  // Without a choice the default follows the viewport across 1536px.
  useEffect(() => {
    const mql = window.matchMedia?.(WIDE_QUERY);
    if (!mql) return;
    const onChange = () => setWide(mql.matches);
    mql.addEventListener('change', onChange);
    return () => mql.removeEventListener('change', onChange);
  }, []);

  const visible = useMemo(() => choice ?? defaultFor(wide), [choice, wide]);

  const toggle = useCallback(
    (key: AccessColumnKey) => {
      if (REQUIRED_ACCESS_COLUMNS.has(key)) return;
      const next = new Set(visible);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      saveChoice(next);
      setChoice(next);
    },
    [visible],
  );

  // Back to "no choice made": the default for the current width, and it follows the width again.
  const reset = useCallback(() => {
    saveChoice(null);
    setChoice(null);
  }, []);

  return { visible, toggle, reset };
}
