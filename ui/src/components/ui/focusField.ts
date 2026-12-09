// Room kept between the field (with its message) and the edge it is scrolled to.
const PAD = 16;

function scrollParent(el: HTMLElement): HTMLElement | null {
  for (let node = el.parentElement; node; node = node.parentElement) {
    const { overflowY } = getComputedStyle(node);
    if ((overflowY === 'auto' || overflowY === 'scroll') && node.scrollHeight > node.clientHeight) return node;
  }
  return null;
}

/**
 * Moves focus to a form control and brings it into view together with the
 * messages it is described by (the error under it), so the edge of a
 * scrolling dialog body or a pinned footer never hides the reason.
 * A plain focus() scrolls only the control itself into view.
 */
export function focusField(el: HTMLElement): void {
  el.focus({ preventScroll: true });
  const messages = (el.getAttribute('aria-describedby') ?? '')
    .split(/\s+/)
    .map((id) => (id ? document.getElementById(id) : null))
    .filter((m): m is HTMLElement => !!m && m.getClientRects().length > 0);
  const rects = [el, ...messages].map((node) => node.getBoundingClientRect());
  const top = Math.min(...rects.map((r) => r.top));
  const bottom = Math.max(...rects.map((r) => r.bottom));

  const box = scrollParent(el);
  const view = box ? box.getBoundingClientRect() : { top: 0, bottom: window.innerHeight };
  let delta = 0;
  if (top < view.top + PAD) delta = top - (view.top + PAD);
  // Down far enough for the message, but never so far that the field leaves the top.
  else if (bottom > view.bottom - PAD) delta = Math.min(bottom - (view.bottom - PAD), top - (view.top + PAD));
  if (delta === 0) return;
  if (box) box.scrollTop += delta;
  else window.scrollBy(0, delta);
}
