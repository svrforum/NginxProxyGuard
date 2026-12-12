import { Fragment, useEffect, useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, ResponsiveContainer,
  Tooltip, XAxis, YAxis,
} from 'recharts'
import {
  downloadTrafficCSV, getRealtimeTraffic, getTrafficSeries, getTrafficSummary,
} from '../api/traffic'
import { fillTrafficBuckets, formatBytes, type TrafficChartPoint } from '../utils/traffic'
import { TIME, formatDateTime } from '../utils/dateTime'
import { chartTooltipStyle, useChartColors } from '../utils/chartColors'
import {
  Button, Card, CardHeader, DataTable, EmptyState, Field, Input, Notice, PageHeader,
  SegmentedControl, Select, Spinner, StatCard, cx,
} from '../components/ui'

type Period = 'hour' | 'day' | 'week' | 'month' | 'custom'
const PERIOD_HOURS: Record<Exclude<Period, 'custom'>, number> = {
  hour: 1, day: 24, week: 168, month: 720,
}
const PERIODS = ['hour', 'day', 'week', 'month', 'custom'] as const

function localInput(date: Date): string {
  const offset = date.getTimezoneOffset() * 60_000
  return new Date(date.getTime() - offset).toISOString().slice(0, 16)
}

function formatCount(value: number): string {
  return value.toLocaleString(undefined, { maximumFractionDigits: 2 })
}

const TICK_BYTE_UNITS = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB']

// Axis ticks keep at most 3 significant digits ("234 KiB", "58.6 KiB", "12.3K")
// so they stay on one line in the axis; tooltips keep the exact value.
function formatBytesTick(value: number): string {
  if (!Number.isFinite(value) || value <= 0) return '0 B'
  const index = value < 1 ? 0 : Math.min(Math.floor(Math.log(value) / Math.log(1024)), TICK_BYTE_UNITS.length - 1)
  return `${(value / 1024 ** index).toLocaleString(undefined, { maximumSignificantDigits: 3 })} ${TICK_BYTE_UNITS[index]}`
}

function formatCountTick(value: number): string {
  return value.toLocaleString(undefined, { notation: 'compact', maximumSignificantDigits: 3 })
}

/** "214.95 KiB" → ["214.95", "KiB"] for a StatCard. */
function splitUnit(text: string): [string, string] {
  const at = text.lastIndexOf(' ')
  return at < 0 ? [text, ''] : [text.slice(0, at), text.slice(at + 1)]
}

/** "photos.example.com" with a line-break opportunity after each dot. */
function breakAfterDots(name: string) {
  const parts = name.split('.')
  return parts.map((part, i) => (
    <Fragment key={i}>{part}{i < parts.length - 1 && <>.<wbr /></>}</Fragment>
  ))
}

// Host names on the comparison chart's axis are cut to fit its 150px; the full
// name is in the SVG <title> (hover) and in the table below.
const AXIS_LABEL_CHARS = 19

function Loading({ text }: { text: string }) {
  return (
    <p role="status" className="flex items-center gap-2 text-sm text-fg-subtle">
      <Spinner size={16} />
      {text}
    </p>
  )
}

export default function TrafficPage() {
  const { t, i18n } = useTranslation('traffic')
  const colors = useChartColors()
  const [period, setPeriod] = useState<Period>('day')
  const [anchor, setAnchor] = useState(() => Date.now())
  const [customStart, setCustomStart] = useState(() => localInput(new Date(Date.now() - 24 * 3600_000)))
  const [customEnd, setCustomEnd] = useState(() => localInput(new Date()))
  const [appliedCustom, setAppliedCustom] = useState<[string, string] | null>(null)
  const [customError, setCustomError] = useState(false)
  const [selectedHost, setSelectedHost] = useState('')
  const [exportError, setExportError] = useState('')
  const [isExporting, setIsExporting] = useState(false)

  useEffect(() => {
    const id = window.setInterval(() => setAnchor(Date.now()), 60_000)
    return () => window.clearInterval(id)
  }, [])

  const range = useMemo(() => {
    if (period === 'custom') {
      if (!appliedCustom) return null
      return { start: appliedCustom[0], end: appliedCustom[1] }
    }
    return {
      start: new Date(anchor - PERIOD_HOURS[period] * 3600_000).toISOString(),
      end: new Date(anchor).toISOString(),
    }
  }, [period, appliedCustom, anchor])

  const summary = useQuery({
    queryKey: ['traffic', 'summary', range?.start, range?.end],
    queryFn: () => getTrafficSummary(range!.start, range!.end),
    enabled: !!range,
    staleTime: 30_000,
  })
  const history = useQuery({
    queryKey: ['traffic', 'series', range?.start, range?.end, selectedHost],
    queryFn: () => getTrafficSeries(range!.start, range!.end, selectedHost),
    enabled: !!range,
    staleTime: 30_000,
  })
  const live = useQuery({
    queryKey: ['traffic', 'realtime', selectedHost],
    queryFn: () => getRealtimeTraffic(selectedHost),
    refetchInterval: 10_000,
  })

  const locale = i18n.resolvedLanguage === 'en' ? 'en-US' : 'ko-KR'
  const timeLabel = (time: string | number, withDate = false) =>
    formatDateTime(time, withDate
      ? { month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit' }
      : TIME, locale)

  const labelFor = (value: string) => value.toLowerCase() === 'unclassified' ? t('unclassified') : value
  const hostOptions = summary.data?.hosts ?? []
  const selectedLabel = selectedHost
    ? labelFor(hostOptions.find(h => h.id === selectedHost)?.domain ?? selectedHost)
    : t('allHosts')
  const selectedTotals = selectedHost
    ? hostOptions.find(h => h.id === selectedHost)
    : summary.data
  const livePoints = live.data ? fillTrafficBuckets(live.data.points,
    new Date(Date.parse(live.data.updated_at) - 180_000).toISOString(), live.data.updated_at, 10) : []
  const historicalPoints = useMemo(() => {
    if (!range || !history.data?.points.length) return []
    const seconds = history.data.resolution === 'day' ? 86400 : history.data.resolution === 'hour' ? 3600 : 300
    return fillTrafficBuckets(history.data.points, range.start, range.end, seconds)
  }, [range, history.data])
  const showDates = period === 'week' || period === 'month' || period === 'custom'

  const onApply = () => {
    const from = new Date(customStart).getTime()
    const to = new Date(customEnd).getTime()
    if (!Number.isFinite(from) || !Number.isFinite(to) || from >= to ||
        to > Date.now() + 60_000 || to - from > 90 * 86400_000 ||
        from < Date.now() - 90 * 86400_000) {
      setAppliedCustom(null)
      setCustomError(true)
      return
    }
    setCustomError(false)
    setAppliedCustom([new Date(from).toISOString(), new Date(to).toISOString()])
  }

  const onExport = async () => {
    if (!range || isExporting) return
    setExportError('')
    setIsExporting(true)
    try {
      await downloadTrafficCSV(range.start, range.end)
    } catch {
      setExportError(t('exportFailed'))
    } finally {
      setIsExporting(false)
    }
  }

  const axisTick = { fontSize: 12, fill: colors.axis }

  // One series per chart, in the first data shade; a flat low-opacity fill
  // instead of the old gradient.
  const chart = (data: TrafficChartPoint[], key: 'bytes' | 'requests', dates: boolean) => (
    <ResponsiveContainer width="100%" height={240}>
      <AreaChart data={data} margin={{ top: 12, right: 10, left: 6, bottom: 0 }}>
        <CartesianGrid stroke={colors.grid} vertical={false} />
        <XAxis dataKey="time" type="number" scale="time" domain={['dataMin', 'dataMax']} tickFormatter={v => timeLabel(Number(v), dates)} tick={axisTick} stroke={colors.grid} tickLine={false} minTickGap={30} />
        <YAxis width={64} tick={axisTick} axisLine={false} tickLine={false} tickFormatter={v => key === 'bytes' ? formatBytesTick(Number(v)) : formatCountTick(Number(v))} />
        <Tooltip {...chartTooltipStyle} cursor={{ stroke: colors.axis, strokeWidth: 1, strokeDasharray: '3 3' }} labelFormatter={v => timeLabel(Number(v), true)} formatter={value => [key === 'bytes' ? formatBytes(Number(value)) : formatCount(Number(value)), t(key)]} />
        <Area type="monotone" dataKey={key} name={t(key)} stroke={colors.data[0]} fill={colors.data[0]} fillOpacity={0.12} strokeWidth={2} isAnimationActive={false} />
      </AreaChart>
    </ResponsiveContainer>
  )

  const chartPair = (data: TrafficChartPoint[], dates: boolean) => (
    <div className="grid gap-6 @3xl:grid-cols-2">
      <div className="min-w-0"><h3 className="mb-2 text-label text-fg-muted">{t('bytes')}</h3>{chart(data, 'bytes', dates)}</div>
      <div className="min-w-0"><h3 className="mb-2 text-label text-fg-muted">{t('requests')}</h3>{chart(data, 'requests', dates)}</div>
    </div>
  )

  const loadError = (retry: () => void) => (
    <Notice role="alert" tone="danger" action={<Button size="sm" onClick={retry}>{t('retry')}</Button>}>
      {t('error')}
    </Notice>
  )

  const withHost = (title: string) => (
    <>{title} · <span className="break-all">{selectedLabel}</span></>
  )

  const tiles = [
    [t('totalBytes'), selectedTotals ? formatBytes(selectedTotals.bytes) : '—'],
    [t('totalRequests'), selectedTotals ? formatCount(selectedTotals.requests) : '—'],
    [t('liveRate'), live.data ? `${formatBytes(live.data.bytes_per_second)}/s` : '—'],
    [t('liveRequests'), live.data ? formatCount(live.data.requests_per_second) : '—'],
  ] as const

  return (
    <div className="@container flex flex-col gap-4">
      <PageHeader
        title={t('title')}
        description={t('description')}
        actions={
          <Button onClick={onExport} disabled={!range} loading={isExporting}>
            {t('export')}
          </Button>
        }
      />
      <Notice tone="info">{t('measurement')}</Notice>
      {exportError && <Notice role="alert" tone="danger">{exportError}</Notice>}

      <Card as="section" aria-label={t('period')} className="flex flex-col gap-4">
        <div className="flex flex-wrap items-end gap-x-6 gap-y-4">
          <Field label={t('period')} group className="max-w-full">
            <SegmentedControl
              options={PERIODS.map(p => ({ value: p, label: t(p) }))}
              value={period}
              onChange={setPeriod}
            />
          </Field>
          <Field label={t('host')} className="w-full @2xl:w-80">
            <Select value={selectedHost} onChange={e => setSelectedHost(e.target.value)}>
              <option value="">{t('allHosts')}</option>
              {hostOptions.map(h => <option key={h.id} value={h.id}>{labelFor(h.domain)}</option>)}
            </Select>
          </Field>
        </div>
        {period === 'custom' && (
          <div className="flex flex-col gap-2 border-t border-subtle pt-4">
            <div className="flex flex-wrap items-end gap-3">
              <Field label={t('start')} className="w-full @lg:w-56">
                <Input type="datetime-local" value={customStart} invalid={customError} onChange={e => { setCustomStart(e.target.value); setCustomError(false) }} />
              </Field>
              <Field label={t('end')} className="w-full @lg:w-56">
                <Input type="datetime-local" value={customEnd} invalid={customError} onChange={e => { setCustomEnd(e.target.value); setCustomError(false) }} />
              </Field>
              <Button variant="primary" onClick={onApply}>{t('apply')}</Button>
            </div>
            {customError ? <p role="alert" className="text-caption text-danger">{t('invalidRange')}</p>
              : !range && <p role="status" className="text-caption text-fg-subtle">{t('customPrompt')}</p>}
          </div>
        )}
      </Card>

      {summary.isError && loadError(() => void summary.refetch())}
      {summary.isPending && range && <Loading text={t('loading')} />}
      <div className="grid grid-cols-1 gap-3 @xl:grid-cols-2 @4xl:grid-cols-4 @4xl:gap-4">
        {tiles.map(([label, text]) => {
          const [value, unit] = splitUnit(text)
          return (
            <StatCard
              key={label}
              label={label}
              value={value}
              unit={unit || undefined}
              caption={selectedHost ? <span className="block truncate" title={selectedLabel}>{selectedLabel}</span> : undefined}
            />
          )
        })}
      </div>

      <Card as="section" aria-label={t('liveTitle')} className="flex flex-col gap-4">
        <CardHeader title={withHost(t('liveTitle'))} action={t('liveHint')} />
        {live.isError ? loadError(() => void live.refetch())
          : live.isPending ? <Loading text={t('loading')} />
          : chartPair(livePoints, false)}
        {live.data && <p className="text-end text-caption text-fg-subtle">{t('updated')}: {timeLabel(live.data.updated_at, true)}</p>}
      </Card>

      <Card as="section" aria-label={t('historyTitle')} className="flex flex-col gap-4">
        <CardHeader title={withHost(t('historyTitle'))} />
        {history.isError ? loadError(() => void history.refetch())
          : !range ? <p role="status" className="text-sm text-fg-subtle">{t('customPrompt')}</p>
          : history.isPending ? <Loading text={t('loading')} />
          : historicalPoints.length === 0 ? <EmptyState title={t('empty')} className="py-8" />
          : chartPair(historicalPoints, showDates)}
      </Card>

      <Card as="section" aria-label={t('compareTitle')} className="flex flex-col gap-4">
        <CardHeader title={t('compareTitle')} />
        {(summary.data?.hosts.length ?? 0) === 0 ? <EmptyState title={t('empty')} className="py-8" /> : (
          <ResponsiveContainer width="100%" height={Math.max(180, Math.min(12, hostOptions.length) * 35)}>
            <BarChart data={hostOptions.slice(0, 12).map(h => ({ ...h, label: labelFor(h.domain) }))} layout="vertical" margin={{ left: 4, right: 12 }}>
              <CartesianGrid stroke={colors.grid} horizontal={false} />
              <XAxis type="number" tickFormatter={v => formatBytesTick(Number(v))} tick={axisTick} stroke={colors.grid} tickLine={false} />
              <YAxis
                dataKey="label"
                type="category"
                width={150}
                axisLine={false}
                tickLine={false}
                tick={({ x, y, payload }) => {
                  const full = String(payload?.value ?? '')
                  const short = full.length > AXIS_LABEL_CHARS ? `${full.slice(0, AXIS_LABEL_CHARS - 1)}…` : full
                  return (
                    <text x={x} y={y} dx={-6} dy={4} textAnchor="end" fontSize={12} fill={colors.axis}>
                      <title>{full}</title>
                      {short}
                    </text>
                  )
                }}
              />
              <Tooltip {...chartTooltipStyle} cursor={{ fill: colors.grid, fillOpacity: 0.5 }} formatter={value => [formatBytes(Number(value)), t('bytes')]} />
              <Bar dataKey="bytes" fill={colors.data[1]} radius={[0, 4, 4, 0]} style={{ cursor: 'pointer' }} onClick={data => { if (data?.id) setSelectedHost(String(data.id)) }} />
            </BarChart>
          </ResponsiveContainer>
        )}
      </Card>

      <Card as="section" aria-label={t('hostTitle')} className="flex flex-col gap-4">
        <CardHeader
          title={t('hostTitle')}
          description={hostOptions.some(h => h.id === 'unclassified') ? t('unclassifiedHint') : undefined}
        />
        {/* Fits at 390px without a sideways scroll: the bytes header may wrap and
            host names break after their dots, so every column and name stays visible. */}
        <DataTable wrapperClassName="-mx-3">
          <thead><tr>
            <th scope="col" className="whitespace-nowrap">{t('host')}</th>
            <th scope="col" className="break-keep text-end">{t('bytes')}</th>
            <th scope="col" className="whitespace-nowrap text-end">{t('requests')}</th>
            <th scope="col" className="whitespace-nowrap text-end">{t('share')}</th>
          </tr></thead>
          <tbody>{hostOptions.map(h => {
            const selected = selectedHost === h.id
            return (
              <tr key={h.id} className={cx(selected && 'bg-chip')}>
                <td className="max-w-0 w-full">
                  <button
                    type="button"
                    className={cx('block max-w-full text-start text-accent [overflow-wrap:anywhere] hover:underline', selected && 'font-semibold')}
                    onClick={() => setSelectedHost(h.id)}
                    aria-pressed={selected}
                  >
                    {breakAfterDots(labelFor(h.domain))}
                  </button>
                </td>
                <td className="whitespace-nowrap text-end tabular-nums">{formatBytes(h.bytes)}</td>
                <td className="whitespace-nowrap text-end tabular-nums">{formatCount(h.requests)}</td>
                <td className="whitespace-nowrap text-end tabular-nums">{h.percentage.toFixed(1)}%</td>
              </tr>
            )
          })}</tbody>
        </DataTable>
        {!summary.isPending && hostOptions.length === 0 && <EmptyState title={t('empty')} className="py-8" />}
      </Card>
    </div>
  )
}
