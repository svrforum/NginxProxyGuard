import { memo } from 'react';
import { useTranslation } from 'react-i18next';
import { Card } from '../../ui';
import type { StatusCodeChartProps } from '../types';

// The status tones the table uses: 2xx success, 4xx warning, 5xx danger, the rest neutral.
const statusTextTone = (code: number) =>
  code >= 500 ? 'text-danger' : code >= 400 ? 'text-warning' : code >= 200 && code < 300 ? 'text-success' : 'text-fg-subtle';

export const StatusCodeChart = memo(function StatusCodeChart({ data }: StatusCodeChartProps) {
  const { t } = useTranslation('logs');
  const total = data.reduce((sum, d) => sum + d.count, 0);

  // Calculate cumulative percentages for the donut
  let cumulative = 0;
  const segments = data.map(d => {
    const percentage = (d.count / total) * 100;
    const segment = {
      ...d,
      percentage,
      startOffset: cumulative,
      tone: statusTextTone(d.status_code),
    };
    cumulative += percentage;
    return segment;
  });

  return (
    <Card padding="sm">
      <h4 className="mb-3 text-label text-fg">{t('stats.statusCodes')}</h4>
      <div className="flex items-center gap-4">
        <div className="relative size-24">
          <svg viewBox="0 0 36 36" className="size-24 -rotate-90" aria-hidden="true">
            {segments.map((seg, i) => (
              <circle
                key={i}
                cx="18"
                cy="18"
                r="15.915"
                fill="transparent"
                stroke="currentColor"
                strokeWidth="3"
                strokeDasharray={`${seg.percentage} ${100 - seg.percentage}`}
                strokeDashoffset={-seg.startOffset}
                className={seg.tone}
              />
            ))}
          </svg>
          <div className="absolute inset-0 flex items-center justify-center">
            <span className="text-caption font-bold tabular-nums text-fg">{total.toLocaleString()}</span>
          </div>
        </div>

        <div className="flex-1 space-y-1">
          {segments.slice(0, 6).map((seg, i) => (
            <div key={i} className="flex items-center gap-2 text-caption">
              <span aria-hidden="true" className={`size-2 rounded-full bg-current ${seg.tone}`} />
              <span className="tabular-nums text-fg">{seg.status_code}</span>
              <span className="ms-auto tabular-nums text-fg-muted">{seg.percentage.toFixed(1)}%</span>
            </div>
          ))}
        </div>
      </div>
    </Card>
  );
});
