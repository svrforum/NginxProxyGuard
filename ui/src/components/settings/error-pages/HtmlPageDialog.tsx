import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useMutation } from '@tanstack/react-query';
import { useDiscardGuard } from '../../../hooks/useDiscardGuard';
import { Button, IconInfo, ModalBody, ModalFooter, ModalHeader, ModalShell, Notice, Textarea } from '../../ui';
import type { HtmlPageEntry } from './htmlPageEntry';

interface HtmlPageDialogProps {
  entry: HtmlPageEntry;
  /** Without settings:write the dialog only shows the HTML and its preview. */
  canWrite: boolean;
  onClose: () => void;
  /** Called after a save; the caller closes the dialog and shows the result on the row. */
  onSaved: () => void;
}

/**
 * Editor for one page: the HTML beside a sandboxed preview from 1024px up,
 * above it below that. nginx serves these pages with scripts blocked, so the
 * preview runs the same way (sandbox=""). A failed save stays here with the
 * error; closing with unsaved text asks first.
 */
export function HtmlPageDialog({ entry, canWrite, onClose, onSaved }: HtmlPageDialogProps) {
  const { t } = useTranslation(['settings', 'common']);
  const titleId = useId();
  const stored = entry.stored?.html ?? '';
  const [html, setHtml] = useState(stored);
  const save = useMutation({ mutationFn: () => entry.save(html), onSuccess: onSaved });
  // Esc and × ask before throwing typed input away; Cancel stays a plain close.
  const requestClose = useDiscardGuard(
    html,
    onClose,
    { title: t('errorPages.discardConfirm'), confirmLabel: t('errorPages.discard') },
    save.isPending,
  );

  const canSave = canWrite && html.trim() !== '' && html !== stored;
  const previewHtml = html.trim() ? html : (entry.emptyPreview ?? '');
  const previewBox = 'h-72 w-full rounded-control border border-subtle lg:h-auto lg:min-h-[26rem] lg:flex-1';

  return (
    <ModalShell
      isOpen
      onClose={requestClose}
      closeOnBackdrop={false}
      labelledById={titleId}
      bodyScroll
      panelClassName="max-w-6xl"
    >
      <ModalHeader
        title={entry.title}
        titleId={titleId}
        subtitle={entry.description}
        onClose={requestClose}
        closeLabel={t('common:buttons.close')}
      />
      <ModalBody variant="surface">
        <p className="flex items-start gap-1.5 text-caption text-fg-subtle">
          <IconInfo size={14} className="mt-px shrink-0" aria-hidden="true" />
          <span>{t('errorPages.noScriptsShort')}</span>
        </p>
        <div className="grid gap-4 lg:grid-cols-2">
          <div className="flex min-w-0 flex-col gap-2">
            <Textarea
              value={html}
              onChange={(e) => setHtml(e.target.value)}
              readOnly={!canWrite}
              rows={16}
              spellCheck={false}
              aria-label={entry.ariaLabel}
              placeholder={entry.placeholder}
              className="min-h-72 font-mono text-caption lg:min-h-[26rem]"
            />
            {canWrite && !html.trim() && (
              <Button size="sm" className="self-start" onClick={() => setHtml(entry.startHtml)}>
                {entry.startLabel}
              </Button>
            )}
          </div>
          <div className="flex min-w-0 flex-col gap-2">
            <p className="text-label text-fg-muted">{t('errorPages.preview')}</p>
            {previewHtml ? (
              <iframe title={entry.previewTitle} sandbox="" srcDoc={previewHtml} className={`${previewBox} bg-white`} />
            ) : (
              <p className={`${previewBox} flex items-center justify-center bg-well p-4 text-center text-sm text-fg-subtle`}>
                {t('errorPages.previewEmpty')}
              </p>
            )}
          </div>
        </div>
        {save.isError && (
          <Notice tone="danger" role="alert">
            {save.error instanceof Error ? save.error.message : t('errorPages.saveError')}
          </Notice>
        )}
      </ModalBody>
      <ModalFooter>
        {!canWrite && <p className="me-auto text-caption text-fg-subtle">{t('common:noPermission')}</p>}
        <Button onClick={onClose} disabled={save.isPending}>
          {canWrite ? t('common:buttons.cancel') : t('common:buttons.close')}
        </Button>
        {canWrite && (
          <Button variant="primary" onClick={() => save.mutate()} disabled={!canSave} loading={save.isPending}>
            {t('errorPages.save')}
          </Button>
        )}
      </ModalFooter>
    </ModalShell>
  );
}
