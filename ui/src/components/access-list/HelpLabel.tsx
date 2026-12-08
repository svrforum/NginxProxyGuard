import { HelpTip } from '../common/HelpTip';

/** A field or section label with its help button next to it (accessControl namespace). */
export function HelpLabel({ text, help, ns = 'accessControl' }: { text: string; help: string; ns?: string }) {
  return (
    <span className="inline-flex items-center gap-1.5">
      {text}
      <HelpTip contentKey={help} ns={ns} />
    </span>
  );
}
