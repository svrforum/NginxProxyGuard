import { Card } from '../Card';
import { GallerySection, Specimen } from './Specimen';

const surfaces = [
  ['bg-page', 'bg-page'],
  ['bg-surface', 'bg-surface'],
  ['bg-raised', 'bg-raised shadow-raised'],
  ['bg-hover', 'bg-hover'],
  ['bg-control', 'bg-control'],
  ['bg-control-hover', 'bg-control-hover'],
  ['bg-chip', 'bg-chip'],
  ['bg-well', 'bg-well'],
  ['bg-inverse', 'bg-inverse'],
] as const;

const fills = [
  ['bg-accent', 'bg-accent'],
  ['bg-accent-hover', 'bg-accent-hover'],
  ['bg-accent-subtle', 'bg-accent-subtle'],
  ['bg-danger', 'bg-danger'],
  ['bg-danger-subtle', 'bg-danger-subtle'],
  ['bg-success', 'bg-success'],
  ['bg-success-subtle', 'bg-success-subtle'],
  ['bg-warning', 'bg-warning'],
  ['bg-warning-subtle', 'bg-warning-subtle'],
  ['bg-data-1', 'bg-data-1'],
  ['bg-data-2', 'bg-data-2'],
  ['bg-data-3', 'bg-data-3'],
  ['bg-data-4', 'bg-data-4'],
] as const;

const texts = [
  ['text-fg', 'text-fg'],
  ['text-fg-muted', 'text-fg-muted'],
  ['text-fg-subtle', 'text-fg-subtle'],
  ['text-fg-disabled', 'text-fg-disabled'],
  ['text-accent', 'text-accent'],
  ['text-danger', 'text-danger'],
  ['text-success', 'text-success'],
  ['text-warning', 'text-warning'],
] as const;

const type = [
  ['text-display · 32/700', 'text-display', '10.36 MB'],
  ['text-title-1 · 24/700', 'text-title-1', '프록시 호스트'],
  ['text-title-2 · 18/700', 'text-title-2', '호스트 시스템 자원'],
  ['text-body · 15/400', 'text-body', '반복된 로그인 실패가 있으면 IP를 자동으로 차단해요.'],
  ['text-label · 14/600', 'text-label', '민감도 수준'],
  ['text-caption · 13/400', 'text-caption', '최근 24시간 · 1분 전에 갱신'],
  ['text-micro · 12/600', 'text-micro', 'HTTP/2'],
] as const;

const radii = [
  ['rounded-badge', 'rounded-badge', '6'],
  ['rounded-control-sm', 'rounded-control-sm', '8'],
  ['rounded-control', 'rounded-control', '12'],
  ['rounded-section', 'rounded-section', '16'],
  ['rounded-card', 'rounded-card', '20'],
  ['rounded-modal', 'rounded-modal', '24'],
] as const;

function Swatch({ name, cls }: { name: string; cls: string }) {
  return (
    <div className="flex min-w-0 flex-col gap-1.5">
      <div className={`h-12 rounded-control-sm border border-subtle ${cls}`} />
      <code className="truncate font-mono text-[0.75rem] text-fg-subtle">{name}</code>
    </div>
  );
}

export function TokensDemo() {
  return (
    <GallerySection id="tokens" title="Tokens">
      <div className="grid gap-4 lg:grid-cols-2">
        <Specimen title="Surfaces (this card is a .surface scope — control/chip/well use in-surface shades)">
          <div className="grid grid-cols-3 gap-3 sm:grid-cols-5">
            {surfaces.map(([n, c]) => (
              <Swatch key={n} name={n} cls={c} />
            ))}
          </div>
        </Specimen>
        <div className="flex flex-col gap-3 rounded-card bg-page p-6 border border-subtle">
          <p className="text-caption font-semibold text-fg-subtle">Same tokens on the page (outside any surface)</p>
          <div className="grid grid-cols-3 gap-3 sm:grid-cols-5">
            {surfaces.slice(4).map(([n, c]) => (
              <Swatch key={n} name={n} cls={c} />
            ))}
          </div>
        </div>
        <Specimen title="Fills">
          <div className="grid grid-cols-3 gap-3 sm:grid-cols-5">
            {fills.map(([n, c]) => (
              <Swatch key={n} name={n} cls={c} />
            ))}
          </div>
        </Specimen>
        <Specimen title="Text and borders">
          <ul className="grid grid-cols-2 gap-x-6 gap-y-2">
            {texts.map(([n, c]) => (
              <li key={n} className={`${c} font-medium`}>
                {n} 가나다 123
              </li>
            ))}
          </ul>
          <div className="grid grid-cols-2 gap-3">
            <div className="h-10 rounded-control border border-subtle px-3 py-2 text-caption text-fg-subtle">border-subtle</div>
            <div className="h-10 rounded-control border border-control px-3 py-2 text-caption text-fg-subtle">border-control</div>
            <div className="h-10 rounded-control border border-accent px-3 py-2 text-caption text-fg-subtle">border-accent</div>
            <div className="h-10 rounded-control border border-danger px-3 py-2 text-caption text-fg-subtle">border-danger</div>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div className="h-10 rounded-control px-3 py-2 text-caption text-fg-subtle ring-2 ring-accent">ring-accent</div>
            <div className="h-10 rounded-control px-3 py-2 text-caption text-fg-subtle outline-2 outline-offset-2 outline-accent">
              outline-accent
            </div>
          </div>
          <ul className="divide-y divide-subtle text-sm">
            <li className="py-2">divide-subtle</li>
            <li className="py-2">between rows</li>
          </ul>
        </Specimen>
        <Specimen title="Type scale">
          <ul className="flex flex-col gap-3">
            {type.map(([n, c, sample]) => (
              <li key={n} className="grid grid-cols-1 items-baseline gap-1 sm:grid-cols-[170px_minmax(0,1fr)] sm:gap-4">
                <code className="font-mono text-[0.75rem] text-fg-subtle">{n}</code>
                <span className={`${c} text-fg ${c === 'text-display' ? 'tabular-nums' : ''}`}>{sample}</span>
              </li>
            ))}
          </ul>
        </Specimen>
        <Specimen title="Radius and elevation" note="Nested surfaces: outer radius = inner radius + padding (menu 14 = item 8 + 6).">
          <div className="grid grid-cols-3 gap-3 sm:grid-cols-6">
            {radii.map(([n, c, px]) => (
              <div key={n} className={`grid h-16 place-content-center bg-well text-center font-mono text-[0.75rem] text-fg-muted ${c}`}>
                {px}
              </div>
            ))}
          </div>
          <div className="grid grid-cols-3 gap-3">
            <div className="rounded-section bg-page p-2">
              <Card padding="none" className="grid h-16 place-content-center text-caption text-fg-muted">
                Card: no shadow
              </Card>
            </div>
            <div className="grid h-20 place-content-center rounded-section bg-raised text-caption text-fg-muted shadow-raised">shadow-raised</div>
            <div className="grid h-20 place-content-center rounded-section bg-raised text-caption text-fg-muted shadow-modal">shadow-modal</div>
          </div>
        </Specimen>
      </div>
    </GallerySection>
  );
}
