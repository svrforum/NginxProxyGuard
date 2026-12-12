import { useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import { checkUpdate } from '../api/settings';
import { Badge, Button, Card, CardHeader, Notice } from './ui';

// Update-check card (#190). Shows installed vs latest release and, when behind,
// the documented manual update command. NPG does NOT update itself — display +
// guidance only.
export default function UpdateCheckCard() {
  const { t } = useTranslation('settings');
  // When the user clicks re-check, the next fetch forces a fresh backend fetch.
  // A ref (not state) so refetch() makes a SINGLE forced call, not two requests.
  const forceNext = useRef(false);

  const { data, isLoading, isFetching, refetch } = useQuery({
    queryKey: ['updateCheck'],
    queryFn: () => {
      const force = forceNext.current;
      forceNext.current = false;
      return checkUpdate(force);
    },
    staleTime: 60 * 60 * 1000, // backend caches for 1h
    refetchOnWindowFocus: false,
  });

  const busy = isLoading || isFetching;

  const handleRecheck = () => {
    forceNext.current = true;
    refetch();
  };

  const updateCmd = 'docker compose pull && docker compose up -d';

  return (
    <Card as="section" aria-label={t('system.update.title')} className="flex flex-col gap-4">
      <CardHeader
        level={3}
        title={t('system.update.title')}
        description={t('system.update.description')}
        action={
          <Button size="sm" onClick={handleRecheck} loading={busy}>
            {busy ? t('system.update.checking') : t('system.update.checkUpdate')}
          </Button>
        }
      />

      <dl className="flex flex-wrap items-center gap-x-6 gap-y-1 text-sm">
        <div className="flex gap-1.5">
          <dt className="text-fg-muted">{t('system.update.currentVersion')}:</dt>
          <dd className="font-semibold text-fg tabular-nums">v{data?.current_version ?? '...'}</dd>
        </div>
        {data && !data.check_failed && data.latest_version && (
          <div className="flex gap-1.5">
            <dt className="text-fg-muted">{t('system.update.latestVersion')}:</dt>
            <dd className="font-semibold text-fg tabular-nums">v{data.latest_version}</dd>
          </div>
        )}
      </dl>

      {data?.check_failed ? (
        <Notice tone="warning">{t('system.update.checkFailed')}</Notice>
      ) : data?.update_available ? (
        <div className="flex flex-col items-start gap-3">
          <Badge tone="warning" dot>
            {t('system.update.newVersionAvailable', { version: `v${data.latest_version}` })}
          </Badge>
          {data.release_url && (
            <a
              href={data.release_url}
              target="_blank"
              rel="noopener noreferrer"
              className="text-sm font-medium text-accent underline-offset-2 hover:underline"
            >
              {t('system.update.releaseNotes')} →
            </a>
          )}
          <div className="flex w-full flex-col gap-1.5">
            <p className="text-caption text-fg-subtle">{t('system.update.guidance')}</p>
            <code className="block w-full select-all break-all rounded-control-sm bg-well px-3 py-2 font-mono text-caption text-fg">
              {updateCmd}
            </code>
          </div>
        </div>
      ) : data ? (
        <Badge tone="success" dot className="self-start">
          {t('system.update.upToDate')}
        </Badge>
      ) : null}
    </Card>
  );
}
