import type { ReactNode } from 'react';
import { Card } from '../Card';
import { cx } from '../cx';

/** A labelled card in the gallery. */
export function Specimen({ title, note, className, children }: { title: string; note?: ReactNode; className?: string; children: ReactNode }) {
  return (
    <Card className={cx('flex flex-col gap-4', className)}>
      <p className="text-caption font-semibold text-fg-subtle">{title}</p>
      {children}
      {note && <p className="text-caption text-fg-subtle">{note}</p>}
    </Card>
  );
}

export function GallerySection({ id, title, children }: { id: string; title: string; children: ReactNode }) {
  return (
    <section id={id} aria-labelledby={`${id}-h`} className="flex scroll-mt-4 flex-col gap-4">
      <h2 id={`${id}-h`} className="text-title-1 text-fg">
        {title}
      </h2>
      {children}
    </section>
  );
}

export function Row({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cx('flex flex-wrap items-center gap-3', className)}>{children}</div>;
}
