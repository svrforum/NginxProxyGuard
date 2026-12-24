import { useId, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useQuery } from '@tanstack/react-query';
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { getSystemHealthHistory } from '../../api/settings';
import { DATE_TIME, HOUR_MINUTE, formatDateTime } from '../../utils/dateTime';
import { chartTooltipStyle, useChartColors, type ChartColors } from '../../utils/chartColors';
import { Card, SegmentedControl, Spinner } from '../ui';

// Time range options for charts
const TIME_RANGES = [
  { value: '1', hours: 1, label: '1h', points: 120 },
  { value: '4', hours: 4, label: '4h', points: 240 },
  { value: '12', hours: 12, label: '12h', points: 360 },
  { value: '24', hours: 24, label: '24h', points: 480 },
] as const;
type RangeValue = (typeof TIME_RANGES)[number]['value'];

type Point = {
  time: string;
  fullTime: string;
  cpu: number;
  memory: number;
  disk: number;
  networkIn: number;
  networkOut: number;
};

function formatRate(value: number): string {
  return value >= 1024 ? `${(value / 1024).toFixed(2)} MB/s` : `${value.toFixed(2)} KB/s`;
}

/** One small area chart. Flat fill at low opacity: the redesign has no gradient fills. */
function HistoryChart({
  title,
  legend,
  data,
  series,
  colors,
  percent,
  formatValue,
}: {
  title: string;
  legend?: { label: string; color: string }[];
  data: Point[];
  series: { key: keyof Point; name: string; color: string }[];
  colors: ChartColors;
  /** 0–100 axis with a % unit. Otherwise KB/s. */
  percent: boolean;
  formatValue: (value: number) => string;
}) {
  const tick = { fontSize: 12, fill: colors.axis };
  return (
    <div className="flex min-w-0 flex-col gap-2">
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
        <h3 className="text-label text-fg">{title}</h3>
        {legend && (
          <ul className="flex flex-wrap gap-x-3 text-caption text-fg-muted">
            {legend.map((item) => (
              <li key={item.label} className="flex items-center gap-1.5">
                <span aria-hidden="true" className="size-2 rounded-[2px]" style={{ backgroundColor: item.color }} />
                {item.label}
              </li>
            ))}
          </ul>
        )}
      </div>
      <div className="h-40">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data} margin={{ top: 4, right: 4, left: 0, bottom: 0 }}>
            <CartesianGrid stroke={colors.grid} vertical={false} />
            <XAxis dataKey="time" tick={tick} stroke={colors.grid} tickLine={false} interval="preserveStartEnd" minTickGap={24} />
            {percent ? (
              <YAxis domain={[0, 100]} tick={tick} axisLine={false} tickLine={false} unit="%" width={44} />
            ) : (
              <YAxis
                tick={tick}
                axisLine={false}
                tickLine={false}
                width={48}
                tickFormatter={(value) => (value >= 1024 ? `${(value / 1024).toFixed(0)}M` : `${value.toFixed(0)}K`)}
              />
            )}
            <Tooltip
              {...chartTooltipStyle}
              cursor={{ stroke: colors.axis, strokeWidth: 1, strokeDasharray: '3 3' }}
              labelFormatter={(_, payload) => payload?.[0]?.payload?.fullTime ?? ''}
              formatter={(value, name) => [formatValue(Number(value) || 0), name]}
            />
            {series.map((s) => (
              <Area
                key={s.key}
                type="monotone"
                dataKey={s.key}
                name={s.name}
                stroke={s.color}
                strokeWidth={2}
                fill={s.color}
                fillOpacity={0.12}
                isAnimationActive={false}
              />
            ))}
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}

/**
 * Resource history under the host resources card, opened by its "Charts"
 * button. Stays mounted while hidden so the chosen range survives a toggle;
 * the history is only fetched while it is shown.
 */
export default function HostHistoryCharts({ id, hidden }: { id: string; hidden: boolean }) {
  const { t, i18n } = useTranslation('dashboard');
  const colors = useChartColors();
  const rangeLabelId = useId();
  const [rangeValue, setRangeValue] = useState<RangeValue>('1');
  const timeRange = TIME_RANGES.find((r) => r.value === rangeValue) ?? TIME_RANGES[0];

  const { data: historyData, isLoading: historyLoading } = useQuery({
    queryKey: ['systemHealthHistory', timeRange.hours],
    queryFn: () => getSystemHealthHistory(timeRange.hours, timeRange.points),
    refetchInterval: 60000,
    enabled: !hidden,
  });

  const chartData = useMemo<Point[]>(() => {
    if (!historyData?.data) return [];
    return historyData.data.map((item, index, arr) => {
      let networkInRate = 0;
      let networkOutRate = 0;

      if (index > 0) {
        const prevItem = arr[index - 1];
        const timeDiff = (new Date(item.recorded_at).getTime() - new Date(prevItem.recorded_at).getTime()) / 1000;
        if (timeDiff > 0) {
          const inDiff = item.network_in >= prevItem.network_in ? item.network_in - prevItem.network_in : item.network_in;
          const outDiff = item.network_out >= prevItem.network_out ? item.network_out - prevItem.network_out : item.network_out;
          networkInRate = inDiff / timeDiff;
          networkOutRate = outDiff / timeDiff;
        }
      }

      const date = new Date(item.recorded_at);

      return {
        time: formatDateTime(date, HOUR_MINUTE, i18n.language),
        fullTime: formatDateTime(date, DATE_TIME, i18n.language),
        cpu: item.cpu_usage,
        memory: item.memory_usage,
        disk: item.disk_usage,
        networkIn: networkInRate / 1024,
        networkOut: networkOutRate / 1024,
      };
    }).slice(1);
  }, [historyData?.data, i18n.language]);

  const pct = (value: number) => `${value.toFixed(1)}%`;
  const [primary, secondary] = colors.series;

  return (
    <Card as="section" id={id} hidden={hidden} aria-label={t('hostResources.title')} className="flex flex-col gap-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <span id={rangeLabelId} className="text-label text-fg-muted">
          {t('hostResources.timeRange', 'Time Range')}
        </span>
        <SegmentedControl
          size="sm"
          aria-labelledby={rangeLabelId}
          options={TIME_RANGES.map((r) => ({ value: r.value, label: r.label }))}
          value={rangeValue}
          onChange={setRangeValue}
        />
      </div>

      {historyLoading ? (
        <div className="grid min-h-40 place-items-center text-fg-subtle">
          <Spinner size={24} label={t('common:status.loading')} />
        </div>
      ) : chartData.length > 0 ? (
        <div className="@container">
          <div className="grid gap-x-8 gap-y-6 @2xl:grid-cols-2">
            <HistoryChart
              title="CPU"
              data={chartData}
              series={[{ key: 'cpu', name: 'CPU', color: primary }]}
              colors={colors}
              percent
              formatValue={pct}
            />
            <HistoryChart
              title={t('hostResources.memory')}
              data={chartData}
              series={[{ key: 'memory', name: t('hostResources.memory'), color: primary }]}
              colors={colors}
              percent
              formatValue={pct}
            />
            <HistoryChart
              title={t('hostResources.disk')}
              data={chartData}
              series={[{ key: 'disk', name: t('hostResources.disk'), color: primary }]}
              colors={colors}
              percent
              formatValue={pct}
            />
            <HistoryChart
              title={t('hostResources.network')}
              legend={[
                { label: t('hostResources.networkIn'), color: primary },
                { label: t('hostResources.networkOut'), color: secondary },
              ]}
              data={chartData}
              series={[
                { key: 'networkIn', name: t('hostResources.networkIn'), color: primary },
                { key: 'networkOut', name: t('hostResources.networkOut'), color: secondary },
              ]}
              colors={colors}
              percent={false}
              formatValue={formatRate}
            />
          </div>
        </div>
      ) : (
        <p className="py-6 text-center text-sm text-fg-subtle">
          {t('hostResources.noData', 'No history data available yet. Data is collected every 30 seconds.')}
        </p>
      )}
    </Card>
  );
}
