import { useTranslation } from 'react-i18next';
import { formatDateTime } from '../../../utils/dateTime';
import { Badge, Button, ListRow, useConfirm } from '../../ui';
import { ResultNotice } from '../ResultNotice';
import type { ActionResult } from '../useActionResult';
import type { HtmlPageEntry } from './htmlPageEntry';

interface HtmlPageRowProps {
  entry: HtmlPageEntry;
  canWrite: boolean;
  onEdit: () => void;
  onReset: () => void;
  resetting: boolean;
  /** The last save or reset of this page, shown under the row. */
  result: ActionResult | null;
  onDismissResult: () => void;
}

/**
 * One page in the list: its name, whether a custom page replaces the built-in
 * one and when it was saved, Edit, and for a custom page a reset that asks
 * before deleting the HTML.
 */
export function HtmlPageRow({ entry, canWrite, onEdit, onReset, resetting, result, onDismissResult }: HtmlPageRowProps) {
  const { t, i18n } = useTranslation(['settings', 'common']);
  const confirm = useConfirm();
  const noPermission = canWrite ? undefined : t('common:noPermission');
  const isCustom = !!entry.stored;

  const askReset = async () => {
    const ok = await confirm({
      title: t('errorPages.resetConfirmTitle', { name: entry.title }),
      description: t('errorPages.resetConfirmBody'),
      confirmLabel: t('errorPages.reset'),
      tone: 'danger',
    });
    if (ok) onReset();
  };

  return (
    <ListRow as="li" interactive={false} data-testid={entry.id} className="flex-wrap gap-x-4 gap-y-2.5">
      <div className="flex min-w-0 flex-1 basis-64 flex-col gap-0.5">
        <p className="flex flex-wrap items-center gap-2 text-[0.9375rem] font-semibold text-fg">
          {entry.title}
          <Badge tone={isCustom ? 'accent' : 'neutral'}>{isCustom ? t('errorPages.custom') : t('errorPages.builtIn')}</Badge>
        </p>
        {entry.description && <p className="text-caption text-fg-subtle">{entry.description}</p>}
        {entry.stored && (
          <p className="text-caption text-fg-subtle tabular-nums">
            {t('errorPages.lastSaved', { when: formatDateTime(entry.stored.updated_at, undefined, i18n.language) })}
          </p>
        )}
      </div>
      <div className="flex shrink-0 flex-wrap items-center gap-2">
        <Button size="sm" onClick={onEdit} aria-label={`${t('errorPages.edit')}: ${entry.title}`}>
          {t('errorPages.edit')}
        </Button>
        {isCustom && (
          <Button
            size="sm"
            variant="danger"
            onClick={askReset}
            loading={resetting}
            disabled={!canWrite}
            title={noPermission}
            aria-label={`${t('errorPages.reset')}: ${entry.title}`}
          >
            {t('errorPages.reset')}
          </Button>
        )}
      </div>
      <ResultNotice result={result} onDismiss={onDismissResult} className="basis-full" />
    </ListRow>
  );
}
