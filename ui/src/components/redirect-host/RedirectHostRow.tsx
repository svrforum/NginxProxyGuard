import { memo } from 'react';
import { useTranslation } from 'react-i18next';
import type { RedirectHost } from '../../types/access';
import {
  Badge,
  Button,
  IconButton,
  IconChevronRight,
  IconEdit,
  IconMore,
  IconTrash,
  List,
  ListRow,
  Menu,
  MenuItem,
  Skeleton,
  Switch,
  cx,
} from '../ui';

// The word next to each status code, as the form's code select spells it.
const CODE_WORD: Record<number, string> = {
  301: 'form.redirectCodePermanent',
  302: 'form.redirectCodeFound',
  307: 'form.redirectCodeTemporary',
  308: 'form.redirectCodePermanent',
};

/** Where a request ends up, as nginx builds it: "auto" keeps the visitor's own protocol, `$uri` marks a kept path. */
function redirectTarget(host: RedirectHost): string {
  const scheme = host.forward_scheme === 'auto' ? 'http(s)' : host.forward_scheme;
  let url = `${scheme}://${host.forward_domain_name}`;
  if (host.forward_path) url += host.forward_path;
  if (host.preserve_path) url += '$uri';
  return url;
}

// Row layout: below the container's 3xl width the row stacks (domains and
// target, then badges, then state on the left and the controls on the right);
// from 3xl it is one line of four columns.
const ROW_GRID =
  'grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-2 ' +
  '@3xl:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)_88px_auto] @3xl:gap-x-4';

interface RedirectHostRowProps {
  host: RedirectHost;
  canWrite: boolean;
  canDelete: boolean;
  /** A delete is on its way; another one waits. */
  deleting?: boolean;
  /** This row's on/off request is on its way. */
  toggling?: boolean;
  onEdit: (host: RedirectHost) => void;
  onDelete: (host: RedirectHost) => void;
  onToggle: (host: RedirectHost) => void;
}

function RedirectHostRowImpl({
  host,
  canWrite,
  canDelete,
  deleting = false,
  toggling = false,
  onEdit,
  onDelete,
  onToggle,
}: RedirectHostRowProps) {
  const { t } = useTranslation(['redirectHost', 'common']);
  const noPermission = t('common:noPermission');
  const [first, ...others] = host.domain_names ?? [];
  const target = redirectTarget(host);
  const codeWord = CODE_WORD[host.redirect_code];
  const editLabel = t('list.edit');

  return (
    <ListRow as="li" interactive={false} data-testid="redirect-host-row" className={ROW_GRID}>
      <div className="col-span-2 min-w-0 @3xl:col-span-1">
        <p
          title={first}
          className={cx('truncate text-base leading-[1.35] font-semibold', host.enabled ? 'text-fg' : 'text-fg-subtle')}
        >
          {first}
        </p>
        {others.length > 0 && (
          <p title={others.join(', ')} className="truncate text-sm font-medium text-fg-muted">
            {others.join(', ')}
          </p>
        )}
        <p className="mt-1 flex min-w-0 items-center gap-1 text-sm text-fg-subtle">
          <IconChevronRight size={14} />
          <code title={target} className="min-w-0 truncate font-mono text-[0.8125rem]">
            {target}
          </code>
        </p>
      </div>

      <div className="col-span-2 flex min-w-0 flex-wrap gap-1.5 @3xl:col-span-1">
        <Badge className="tabular-nums">
          {host.redirect_code}
          {codeWord && ` · ${t(codeWord)}`}
        </Badge>
        {host.ssl_enabled && <Badge>HTTPS</Badge>}
        {host.block_exploits && <Badge>{t('form.blockExploits')}</Badge>}
      </div>

      <span
        data-status={host.enabled ? 'enabled' : 'disabled'}
        className={cx(
          'inline-flex items-center gap-1.5 text-[0.8125rem] leading-none font-semibold whitespace-nowrap',
          host.enabled ? 'text-success' : 'text-fg-subtle',
        )}
      >
        <span aria-hidden="true" className="size-1.5 rounded-full bg-current" />
        {host.enabled ? t('badges.active') : t('badges.disabled')}
      </span>

      <div className="flex items-center justify-end gap-1">
        {/* Busy while its request runs; a failure puts it back (RedirectHostManager).
            Busy ignores presses instead of disabling, so keyboard focus stays on it. */}
        <Switch
          checked={host.enabled}
          onChange={() => {
            if (!toggling) onToggle(host);
          }}
          disabled={!canWrite}
          aria-busy={toggling || undefined}
          aria-label={t('list.toggleEnable')}
          title={canWrite ? (host.enabled ? t('common:buttons.disable') : t('common:buttons.enable')) : noPermission}
          className="me-1.5 aria-busy:cursor-progress aria-busy:opacity-60"
        />
        {/* Icon and word on a wide row, the icon alone (named) on a narrow one. */}
        <div className="hidden @3xl:block">
          <Button
            variant="ghost"
            size="sm"
            leadingIcon={<IconEdit />}
            disabled={!canWrite}
            title={canWrite ? undefined : noPermission}
            onClick={() => onEdit(host)}
          >
            {editLabel}
          </Button>
        </div>
        <div className="@3xl:hidden">
          <IconButton
            variant="ghost"
            size="sm"
            icon={<IconEdit />}
            aria-label={editLabel}
            title={canWrite ? editLabel : noPermission}
            disabled={!canWrite}
            onClick={() => onEdit(host)}
          />
        </div>
        <Menu
          trigger={
            <IconButton
              variant="ghost"
              size="sm"
              icon={<IconMore />}
              aria-label={t('list.more')}
              title={canDelete ? t('list.more') : noPermission}
              disabled={!canDelete}
            />
          }
        >
          <MenuItem icon={<IconTrash />} danger disabled={deleting} onSelect={() => onDelete(host)}>
            {t('list.delete')}
          </MenuItem>
        </Menu>
      </div>
    </ListRow>
  );
}

export const RedirectHostRow = memo(RedirectHostRowImpl);

/** Placeholder rows with the real row's shape, so the page does not jump when the list arrives. */
export function RedirectHostListSkeleton({ rows = 4 }: { rows?: number }) {
  return (
    <List as="ul" aria-hidden="true">
      {Array.from({ length: rows }, (_, i) => (
        <ListRow key={i} as="li" interactive={false} className={ROW_GRID}>
          <div className="col-span-2 flex min-w-0 flex-col gap-2 @3xl:col-span-1">
            <Skeleton className="h-4 w-3/5" />
            <Skeleton className="h-3 w-2/5" />
          </div>
          <div className="col-span-2 flex gap-1.5 @3xl:col-span-1">
            <Skeleton className="h-[22px] w-16" />
            <Skeleton className="h-[22px] w-10" />
          </div>
          <Skeleton className="h-3 w-10" />
          <Skeleton className="h-6 w-20 justify-self-end" />
        </ListRow>
      ))}
    </List>
  );
}
