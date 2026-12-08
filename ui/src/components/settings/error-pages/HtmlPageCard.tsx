import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Badge, Button, Section, Textarea, useConfirm } from '../../ui';
import { ResultNotice } from '../ResultNotice';
import type { ActionResult } from '../useActionResult';

interface HtmlPageCardProps {
  testId: string;
  /** "403 · Blocked": also names the page in the reset question. */
  title: string;
  description?: string;
  isCustom: boolean;
  html: string;
  onHtml: (html: string) => void;
  ariaLabel: string;
  placeholder: string;
  previewTitle: string;
  /** What the preview shows; empty hides the preview button. */
  previewHtml: string;
  /** Fills an empty field with a starting point. */
  startLabel: string;
  onStart: () => void;
  canWrite: boolean;
  busy: boolean;
  saveDisabled: boolean;
  onSave: () => void;
  onReset: () => void;
  result: ActionResult | null;
  onDismissResult: () => void;
}

/**
 * One page of HTML NPG serves itself: the field, a sandboxed preview (nginx
 * serves these with scripts blocked, so the preview runs the same way), Save
 * at the card's top right, and a reset that asks before deleting the HTML.
 */
export function HtmlPageCard(props: HtmlPageCardProps) {
  const { t } = useTranslation(['settings', 'common']);
  const confirm = useConfirm();
  const [preview, setPreview] = useState(false);
  const noPermission = props.canWrite ? undefined : t('common:noPermission');

  const askReset = async () => {
    const ok = await confirm({
      title: t('errorPages.resetConfirmTitle', { name: props.title }),
      description: t('errorPages.resetConfirmBody'),
      confirmLabel: t('errorPages.reset'),
      tone: 'danger',
    });
    if (ok) props.onReset();
  };

  return (
    <Section
      data-testid={props.testId}
      title={
        <span className="inline-flex flex-wrap items-center gap-2">
          {props.title}
          <Badge tone={props.isCustom ? 'accent' : 'neutral'}>{props.isCustom ? t('errorPages.custom') : t('errorPages.builtIn')}</Badge>
        </span>
      }
      description={props.description}
      action={
        <Button variant="primary" size="sm" onClick={props.onSave} disabled={props.saveDisabled || !props.canWrite} title={noPermission} loading={props.busy}>
          {t('errorPages.save')}
        </Button>
      }
    >
      <Textarea
        value={props.html}
        onChange={(e) => props.onHtml(e.target.value)}
        readOnly={!props.canWrite}
        rows={10}
        spellCheck={false}
        aria-label={props.ariaLabel}
        placeholder={props.placeholder}
        className={props.html ? 'font-mono text-caption' : undefined}
      />

      {preview && props.previewHtml && (
        <iframe
          title={props.previewTitle}
          sandbox=""
          srcDoc={props.previewHtml}
          className="h-72 w-full rounded-control border border-subtle bg-white"
        />
      )}

      <ResultNotice result={props.result} onDismiss={props.onDismissResult} />

      <div className="flex flex-wrap gap-2">
        {props.canWrite && !props.html.trim() && (
          <Button size="sm" onClick={props.onStart}>
            {props.startLabel}
          </Button>
        )}
        <Button size="sm" onClick={() => setPreview((v) => !v)} disabled={!props.previewHtml} aria-pressed={preview}>
          {preview ? t('errorPages.hidePreview') : t('errorPages.preview')}
        </Button>
        {props.isCustom && (
          <Button size="sm" variant="danger" onClick={askReset} disabled={props.busy || !props.canWrite} title={noPermission}>
            {t('errorPages.reset')}
          </Button>
        )}
      </div>
    </Section>
  );
}
