import { memo } from 'react';
import { useTranslation } from 'react-i18next';
import { Card } from '../../ui';
import type { BarChartProps } from '../types';

/** One series per chart, so every bar is the same colour; the number is written beside it. */
export const BarChart = memo(function BarChart({ data, title, maxItems = 10 }: BarChartProps) {
  const { t } = useTranslation('logs');
  const displayData = data.slice(0, maxItems);
  const maxValue = Math.max(...displayData.map(d => d.value), 1);

  return (
    <Card padding="sm">
      <h4 className="mb-3 text-label text-fg">{title}</h4>
      <div className="space-y-2">
        {displayData.length === 0 ? (
          <p className="py-4 text-center text-caption text-fg-subtle">{t('charts.noData')}</p>
        ) : (
          displayData.map((item, index) => (
            <div key={index} className="flex items-center gap-2">
              <span className="w-36 truncate font-mono text-caption text-fg-muted" title={item.label}>
                {item.label}
              </span>
              <div className="h-2 min-w-[60px] flex-1 overflow-hidden rounded-full bg-well">
                <div
                  className="h-full rounded-full bg-data-1 transition-[width] duration-300 motion-reduce:transition-none"
                  style={{ width: `${(item.value / maxValue) * 100}%` }}
                />
              </div>
              <span className="w-14 text-end text-caption font-medium tabular-nums text-fg">
                {item.value.toLocaleString()}
              </span>
            </div>
          ))
        )}
      </div>
    </Card>
  );
});
