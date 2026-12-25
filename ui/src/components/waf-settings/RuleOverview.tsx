import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { exceptionsKey, fetchExceptions } from '../../api/exceptions';
import { fetchLogStats } from '../../api/logs';
import { usePermissions } from '../../hooks/usePermissions';
import { ExceptionRow } from '../exceptions/ExceptionRow';
import { exceptionKey } from '../exceptions/exceptionGroups';
import { ErrorBanner, Section, Skeleton, buttonClasses } from '../ui';
import { familyName } from './ruleFamilies';

const WEEK = 7 * 24 * 60 * 60 * 1000;
const LISTED = 5;

/** What the page is opened for: the rules that caught something, and the ones that are off. */
export function RuleOverview() {
  const { t } = useTranslation(['waf', 'common', 'exceptions']);
  const { can } = usePermissions();
  const [failed, setFailed] = useState('');
  // Once per visit: a start that moves with every render would ask again and again.
  const [since] = useState(() => new Date(Date.now() - WEEK).toISOString());
  const caught = useQuery({
    queryKey: ['waf-rules-caught', since],
    queryFn: () => fetchLogStats({ log_type: 'modsec', start_time: since }),
    enabled: can('logs:read'),
  });
  const { data: exceptions } = useQuery({ queryKey: exceptionsKey, queryFn: fetchExceptions, staleTime: 0 });
  const off = (exceptions?.items ?? []).filter((e) => e.kind === 'waf_rule');
  const rules = caught.data?.top_rule_ids ?? [];

  return (
    <>
      {can('logs:read') && (
        <Section title={t('overview.caught')} description={t('overview.caughtHint')}>
          {caught.error ? (
            <ErrorBanner title={t('common:messages.loadingError')} detail={(caught.error as Error).message} onRetry={() => void caught.refetch()} />
          ) : !caught.data ? (
            <Skeleton className="h-24" />
          ) : rules.length === 0 ? (
            <p className="text-sm text-fg-subtle">{t('overview.none')}</p>
          ) : (
            <ul className="flex flex-col divide-y divide-subtle">
              {rules.map((r) => (
                <li key={r.rule_id} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1.5 py-3 first:pt-0 last:pb-0">
                  <div className="min-w-0 flex-1">
                    <p className="text-sm font-semibold text-fg">
                      {familyName(t, String(Math.floor(r.rule_id / 1000)), '')} <span className="font-mono font-normal text-fg-muted">{r.rule_id}</span>
                    </p>
                    <p className="text-caption break-words text-fg-subtle">{r.message}</p>
                  </div>
                  <span className="text-sm text-fg-muted tabular-nums">{t('overview.times', { count: r.count, formatted: r.count.toLocaleString() })}</span>
                  <Link to={`/logs/waf-events?rule_id=${r.rule_id}&start_time=${encodeURIComponent(since)}`} className={buttonClasses({ size: 'sm' })}>
                    {t('overview.events')}
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Section>
      )}

      {failed && <ErrorBanner title={t('exceptions:removeFailed')} detail={failed} onDismiss={() => setFailed('')} />}
      {off.length > 0 && (
        <Section
          title={t('overview.off')}
          description={t('overview.offHint')}
          action={off.length > LISTED && <Link to="/waf/exceptions?show=requests" className={buttonClasses({ size: 'sm' })}>{t('overview.allOff', { count: off.length })}</Link>}
        >
          <ul className="flex flex-col divide-y divide-subtle">
            {off.slice(0, LISTED).map((e) => <ExceptionRow key={exceptionKey(e)} exception={e} page="/waf/settings" onFailed={setFailed} />)}
          </ul>
        </Section>
      )}
    </>
  );
}
