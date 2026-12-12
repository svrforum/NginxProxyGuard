// The three optional fonts in Account → Language & Font ship with the app, but a
// browser only downloads one after it has been picked: each loader pulls that
// font's @font-face rules as its own CSS chunk. <html data-font> is the single
// source of truth for the active font, so this follows the attribute instead of
// being called from every place that sets it.
const loaders: Record<string, () => Promise<unknown>> = {
  inter: () => import('@fontsource-variable/inter/wght.css'),
  'noto-sans-kr': () => import('@fontsource-variable/noto-sans-kr/wght.css'),
  'gowun-batang': () =>
    Promise.all([import('@fontsource/gowun-batang/400.css'), import('@fontsource/gowun-batang/700.css')]),
};

const requested = new Set<string>();

function loadActiveFont() {
  const font = document.documentElement.getAttribute('data-font') ?? '';
  const loader = loaders[font];
  if (!loader || requested.has(font)) return;
  requested.add(font);
  // A failed load (offline, stale chunk after an upgrade) leaves the fallback
  // font in place; forget the attempt so the next change tries again.
  loader().catch(() => requested.delete(font));
}

loadActiveFont();
new MutationObserver(loadActiveFont).observe(document.documentElement, {
  attributes: true,
  attributeFilter: ['data-font'],
});
