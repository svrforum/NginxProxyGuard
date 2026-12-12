import { useEffect, useId, useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { getRawLogReclaimStatus, startRawLogReclaim, stopRawLogReclaim } from '../../api/rawLogReclaim';
import { ApiError } from '../../api/client';
import type { LogRawReclaimStatus, RawLogReclaimJobStatus } from '../../types/rawLogReclaim';
import { usePermissions } from '../../hooks/usePermissions';
import { HOUR_MINUTE, formatDateTime } from '../../utils/dateTime';
import {
  Badge,
  Button,
  Field,
  Input,
  ModalBody,
  ModalFooter,
  ModalHeader,
  ModalShell,
  Notice,
  Section,
  Skeleton,
  type BadgeTone,
} from '../ui';
import { ResultNotice } from './ResultNotice';
import { useActionResult } from './useActionResult';

const QUERY_KEY = ['rawLogReclaim'];

function formatBytes(bytes: number | undefined): string {
  if (!bytes || bytes <= 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(sizes.length - 1, Math.floor(Math.log(bytes) / Math.log(k)));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
}

// Days are UTC chunks on the server; show the same date it logs, whatever
// offset the timestamp carries.
function dayOf(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso.slice(0, 10) : d.toISOString().slice(0, 10);
}

// In the UI's language, not the browser's: the sentence around it is.
function timeOf(iso: string, lang: string): string {
  return formatDateTime(iso, HOUR_MINUTE, lang);
}

const STATUS_TONE: Record<RawLogReclaimJobStatus, BadgeTone> = {
  idle: 'neutral',
  running: 'accent',
  paused: 'warning',
  done: 'success',
  failed: 'danger',
};

/** One figure: label, value, a line under it. */
function Figure({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="min-w-0 rounded-control bg-well p-4">
      <p className="text-caption font-medium text-fg-subtle">{label}</p>
      {children}
    </div>
  );
}

/**
 * Settings > Maintenance: the opt-in removal of the raw_log copies kept in old
 * compressed log history. Irreversible for the database copy, so Start goes
 * through a confirmation that names what is lost.
 */
export default function LogRawReclaimCard() {
  const { t, i18n } = useTranslation(['settings', 'common']);
  const queryClient = useQueryClient();
  const { can } = usePermissions();
  const canWrite = can('settings:write');
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [maxChunks, setMaxChunks] = useState('');
  const [message, setMessage, clearMessage] = useActionResult();
  const titleId = useId();
  const k = (key: string) => `system.maintenance.rawReclaim.${key}`;

  const { data: st, isLoading, error } = useQuery({
    queryKey: QUERY_KEY,
    // Measuring what is left costs the server a pass over the compressed days
    // (cached 10 minutes there); skip it while the job runs and this polls.
    queryFn: () => {
      const prev = queryClient.getQueryData<LogRawReclaimStatus>(QUERY_KEY);
      return getRawLogReclaimStatus(prev?.status !== 'running');
    },
    refetchInterval: (query) => (query.state.data?.status === 'running' ? 5000 : false),
  });

  // When a run ends, measure once more: what is left has changed.
  const lastStatus = useRef<RawLogReclaimJobStatus | undefined>(undefined);
  useEffect(() => {
    const prev = lastStatus.current;
    lastStatus.current = st?.status;
    if (prev === 'running' && st && st.status !== 'running') {
      queryClient.invalidateQueries({ queryKey: QUERY_KEY });
    }
  }, [st, queryClient]);

  const showMessage = (type: 'success' | 'error', text: string) => setMessage({ type, text });

  const errorText = (err: unknown): string => {
    if (err instanceof ApiError && err.code) {
      const known = ['already_running', 'unsupported', 'free_space_unknown', 'insufficient_space'];
      if (known.includes(err.code)) return t(k(`errors.${err.code}`));
    }
    return t(k('errors.generic'), { message: err instanceof Error ? err.message : String(err) });
  };

  const startMutation = useMutation({
    mutationFn: (max?: number) => startRawLogReclaim(max ? { max_chunks: max } : {}),
    onSuccess: (data) => {
      queryClient.setQueryData(QUERY_KEY, data);
      setConfirmOpen(false);
      setMaxChunks('');
    },
    onError: (err) => {
      setConfirmOpen(false);
      showMessage('error', errorText(err));
      queryClient.invalidateQueries({ queryKey: QUERY_KEY });
    },
  });

  const stopMutation = useMutation({
    mutationFn: stopRawLogReclaim,
    onSuccess: (data) => queryClient.setQueryData(QUERY_KEY, data),
    onError: (err) => showMessage('error', errorText(err)),
  });

  if (isLoading) {
    return (
      <Section title={t(k('title'))}>
        <Skeleton className="h-24" />
      </Section>
    );
  }
  if (error || !st) {
    return (
      <Section title={t(k('title'))}>
        <p role="alert" className="text-body text-danger">
          {errorText(error)}
        </p>
      </Section>
    );
  }

  const running = st.status === 'running';
  const resumable = st.status === 'paused' || st.status === 'failed';
  const progressBase = st.reclaimed_bytes + st.remaining_raw_bytes;
  const progressPct = progressBase > 0 ? Math.min(100, Math.round((st.reclaimed_bytes / progressBase) * 100)) : 0;
  const freeKnown = st.free_bytes !== undefined;
  const short = freeKnown && st.required_free_bytes > 0 && (st.free_bytes ?? 0) < st.required_free_bytes;
  const nothingLeft = st.estimated_reclaimable_bytes !== undefined && st.estimated_reclaimable_bytes === 0 && st.chunks_pending === 0;
  const startDisabled = !st.supported || !freeKnown || short || startMutation.isPending || (nothingLeft && !resumable);

  const confirmStart = () => {
    const n = parseInt(maxChunks, 10);
    startMutation.mutate(Number.isFinite(n) && n >= 1 ? n : undefined);
  };

  return (
    <Section
      title={t(k('title'))}
      description={t(k('description'))}
      action={
        <Badge tone={STATUS_TONE[st.status] ?? 'neutral'} dot>
          {t(k(`status.${st.status}`))}
        </Badge>
      }
    >
      <p className="-mt-2 text-caption font-medium text-warning">{t(k('irreversible'))}</p>

      <ResultNotice result={message} onDismiss={clearMessage} />

      {!st.supported && (
        <Notice tone="warning">
          <p className="font-semibold">{t(k('unsupported'))}</p>
          {st.unsupported_reason && <p className="mt-1">{t(k(`unsupportedReasons.${st.unsupported_reason}`))}</p>}
        </Notice>
      )}

      {/* Figures */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <Figure label={t(k('estimate'))}>
          {st.estimated_reclaimable_bytes === undefined ? (
            <p className="mt-1 text-body text-fg-subtle">{st.supported ? t(k('estimating')) : '—'}</p>
          ) : st.estimated_reclaimable_bytes === 0 ? (
            <p className="mt-1 text-body text-fg-muted">{t(k('estimateNone'))}</p>
          ) : (
            <>
              <p className="mt-1 text-title-2 font-bold text-fg">{formatBytes(st.estimated_reclaimable_bytes)}</p>
              <p className="text-caption text-fg-subtle">{t(k('estimateDays'), { count: st.estimate_chunks ?? 0 })}</p>
            </>
          )}
        </Figure>
        <Figure label={t(k('modsecKept'))}>
          <p className="mt-1 text-title-2 font-bold text-fg">
            {st.modsec_raw_bytes === undefined ? '—' : formatBytes(st.modsec_raw_bytes)}
          </p>
          <p className="text-caption text-fg-subtle">{t(k('modsecKeptHint'))}</p>
        </Figure>
        <Figure label={t(k('freeSpace'))}>
          <p className={`mt-1 text-title-2 font-bold ${short ? 'text-danger' : 'text-fg'}`}>
            {freeKnown ? formatBytes(st.free_bytes) : t(k('freeUnknownShort'))}
          </p>
          {st.required_free_bytes > 0 && (
            <p className="text-caption text-fg-subtle">{t(k('required'), { size: formatBytes(st.required_free_bytes) })}</p>
          )}
        </Figure>
      </div>

      {/* Progress */}
      {st.chunks_total > 0 && (
        <div>
          <div className="flex flex-wrap items-baseline justify-between gap-2 text-body">
            <span className="font-medium text-fg-muted">{t(k('progress'))}</span>
            <span className="text-fg-subtle">
              {t(k('progressDays'), { done: st.chunks_done, total: st.chunks_total })}
              {' · '}
              {t(k('reclaimed'), { size: formatBytes(st.reclaimed_bytes) })}
            </span>
          </div>
          <div
            className="mt-2 h-2 w-full overflow-hidden rounded-full bg-well"
            role="progressbar"
            aria-label={t(k('progress'))}
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={progressPct}
          >
            <div className="h-full rounded-full bg-accent transition-[width] duration-300" style={{ width: `${progressPct}%` }} />
          </div>
          <div className="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-caption text-fg-subtle">
            {st.remaining_raw_bytes > 0 && <span>{t(k('remaining'), { size: formatBytes(st.remaining_raw_bytes) })}</span>}
            {st.chunks_skipped > 0 && <span>{t(k('skipped'), { count: st.chunks_skipped })}</span>}
            {st.chunks_failed > 0 && <span className="text-danger">{t(k('failedDays'), { count: st.chunks_failed })}</span>}
          </div>
        </div>
      )}

      {/* Current day and step */}
      {running && (
        <Notice tone="info">
          {st.resume_at ? (
            <p>{t(k('resumeAt'), { time: timeOf(st.resume_at, i18n.language) })}</p>
          ) : st.current_chunk ? (
            <>
              <p className="font-medium">{t(k('current'), { day: dayOf(st.current_chunk.range_start) })}</p>
              <p className="mt-0.5">
                {t(k(`steps.${st.current_chunk.step}`))}
                <span className="ml-2 text-caption">{t(k('since'), { time: timeOf(st.current_chunk.since, i18n.language) })}</span>
              </p>
            </>
          ) : (
            <p>{t(k('preparing'))}</p>
          )}
        </Notice>
      )}

      {st.last_error && (
        <Notice tone="danger">
          <p className="font-semibold">{t(k('lastError'))}</p>
          <p className="mt-1 break-words">{st.last_error}</p>
        </Notice>
      )}

      {st.supported && !running && !freeKnown && st.estimated_at && (
        <p className="text-body text-warning">{t(k('freeUnknown'))}</p>
      )}
      {st.supported && !running && short && (
        <p className="text-body text-danger">
          {t(k('needSpace'), { required: formatBytes(st.required_free_bytes), free: formatBytes(st.free_bytes) })}
        </p>
      )}

      {/* Actions */}
      <div className="flex flex-wrap items-center justify-end gap-3">
        {!canWrite && <span className="text-caption text-fg-subtle">{t(k('readOnly'))}</span>}
        {canWrite && running && (
          <Button onClick={() => stopMutation.mutate()} loading={stopMutation.isPending}>
            {stopMutation.isPending ? t(k('stopping')) : t(k('stop'))}
          </Button>
        )}
        {canWrite && !running && (
          <Button variant="danger" onClick={() => setConfirmOpen(true)} disabled={startDisabled}>
            {resumable ? t(k('resume')) : t(k('start'))}
          </Button>
        )}
      </div>

      <ModalShell
        isOpen={confirmOpen}
        onClose={() => !startMutation.isPending && setConfirmOpen(false)}
        closeOnBackdrop={false}
        panelClassName="max-w-lg"
        labelledById={titleId}
        bodyScroll
      >
        <ModalHeader
          titleId={titleId}
          title={t(k('confirm.title'))}
          onClose={() => !startMutation.isPending && setConfirmOpen(false)}
          closeLabel={t('common:buttons.close')}
        />
        <ModalBody variant="surface">
          <p className="text-body text-fg-muted">{t(k('confirm.intro'))}</p>
          <Notice tone="danger">
            <p className="font-medium">{t(k('confirm.removedTitle'))}</p>
            <ul className="mt-1 list-disc space-y-0.5 pl-5">
              <li>{t(k('confirm.removedUser'))}</li>
              <li>{t(k('confirm.removedTimings'))}</li>
              <li>{t(k('confirm.removedAsn'))}</li>
              <li>{t(k('confirm.removedPrefix'))}</li>
            </ul>
          </Notice>
          <p className="text-body text-fg-muted">{t(k('confirm.kept'))}</p>
          <p className="text-body font-medium text-fg">{t(k('confirm.files'))}</p>
          <p className="text-body text-fg-subtle">{t(k('confirm.wait'))}</p>
          <Field label={t(k('confirm.maxChunks'))} hint={t(k('confirm.maxChunksHint'))}>
            {(control) => (
              <div className="w-32">
                <Input {...control} type="number" min={1} value={maxChunks} onChange={(e) => setMaxChunks(e.target.value)} placeholder="—" />
              </div>
            )}
          </Field>
        </ModalBody>
        <ModalFooter>
          <Button onClick={() => setConfirmOpen(false)} disabled={startMutation.isPending}>
            {t('common:buttons.cancel')}
          </Button>
          <Button variant="dangerSolid" onClick={confirmStart} loading={startMutation.isPending}>
            {startMutation.isPending ? t(k('starting')) : t(k('confirm.confirm'))}
          </Button>
        </ModalFooter>
      </ModalShell>
    </Section>
  );
}
