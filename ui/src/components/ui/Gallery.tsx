import { useDarkMode } from '../../hooks/useDarkMode';
import { BrandMark } from './BrandMark';
import { ControlsDemo } from './gallery/ControlsDemo';
import { DataDemo } from './gallery/DataDemo';
import { DisplayDemo } from './gallery/DisplayDemo';
import { ModalDemo } from './gallery/ModalDemo';
import { TokensDemo } from './gallery/TokensDemo';
import { SegmentedControl } from './SegmentedControl';

/**
 * Dev-only component gallery at /__ui (mounted from main.tsx behind
 * import.meta.env.DEV, so it never reaches the production bundle).
 */
export default function Gallery() {
  const { isDark, toggle } = useDarkMode();
  return (
    <div className="min-h-screen bg-page text-fg">
      <div className="mx-auto flex max-w-[1240px] flex-col gap-12 px-4 pt-8 pb-24 sm:px-5 sm:pt-10">
        <header className="flex flex-wrap items-end justify-between gap-6">
          <div className="flex flex-col gap-2">
            <p className="flex items-center gap-2 text-label text-accent">
              <BrandMark size={20} alt="" />
              Nginx Proxy Guard · UI gallery
            </p>
            <h1 className="text-display text-fg">Tokens and components</h1>
            <p className="max-w-[38em] text-fg-muted">
              Every shared component in <code className="font-mono text-[0.8125rem]">components/ui</code> and its states. Dev
              server only.
            </p>
            <nav aria-label="Sections" className="mt-2 flex flex-wrap gap-2">
              {[
                ['tokens', 'Tokens'],
                ['controls', 'Controls'],
                ['display', 'Display'],
                ['data', 'Data'],
                ['modal', 'Modal'],
              ].map(([id, label]) => (
                <a
                  key={id}
                  href={`#${id}`}
                  className="inline-flex h-8 items-center rounded-full bg-control px-3 text-[0.8125rem] font-medium text-fg-muted no-underline hover:bg-control-hover"
                >
                  {label}
                </a>
              ))}
            </nav>
          </div>
          <SegmentedControl
            aria-label="Theme"
            value={isDark ? 'dark' : 'light'}
            onChange={(v) => {
              if ((v === 'dark') !== isDark) toggle();
            }}
            options={[
              { value: 'light', label: 'Light' },
              { value: 'dark', label: 'Dark' },
            ]}
          />
        </header>
        <TokensDemo />
        <ControlsDemo />
        <DisplayDemo />
        <DataDemo />
        <ModalDemo />
      </div>
    </div>
  );
}
