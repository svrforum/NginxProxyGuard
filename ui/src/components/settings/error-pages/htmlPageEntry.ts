/** One page of HTML NPG serves itself, as the error page list and its editor see it. */
export interface HtmlPageEntry {
  /** Row test id: `error-page-<status>` or `maintenance-page`. */
  id: string;
  /** "403 · Blocked": also names the page in the reset question. */
  title: string;
  description?: string;
  /** The custom page; null while the built-in one is served. */
  stored: { html: string; updated_at: string } | null;
  ariaLabel: string;
  placeholder: string;
  previewTitle: string;
  /** Label and HTML of the button that fills an empty field with a starting point. */
  startLabel: string;
  startHtml: string;
  /** What the preview shows while the field is empty (the maintenance page's built-in). */
  emptyPreview?: string;
  /** React Query key holding `stored`, refreshed after a save or a reset. */
  queryKey: string;
  save: (html: string) => Promise<unknown>;
  reset: () => Promise<unknown>;
}
