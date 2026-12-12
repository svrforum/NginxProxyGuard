import { useMemo, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { useNavigate } from 'react-router-dom';
import type { GeoIPStatsResponse } from '../../api/settings';
import type { DashboardSummary } from '../../types/settings';
import { useCountryName } from '../../utils/countryName';
import WorldMapVisualization from '../WorldMapVisualization';
import { Card, CardHeader, IconChevronRight, IconGlobe } from '../ui';
import { formatNumber } from './format';
import type { DashboardLinks } from './links';

const isCountryCode = (code: string | undefined) => !!code && /^[A-Z]{2}$/i.test(code);

/** Country code in a fixed slot where a flag emoji used to be (flags render as letters on Windows anyway). */
function CodeSlot({ children }: { children: ReactNode }) {
  return (
    <span className="inline-grid w-7 shrink-0 place-items-center font-mono text-caption text-fg-subtle uppercase">
      {children}
    </span>
  );
}

function Figures({ count, percentage }: { count: number; percentage?: number }) {
  return (
    <span className="shrink-0 text-end tabular-nums">
      <span className="font-bold text-fg">{formatNumber(count)}</span>
      {percentage != null && <span className="ms-2 text-caption text-fg-subtle">({percentage.toFixed(1)}%)</span>}
    </span>
  );
}

export default function GeoSection({
  geoIPStats,
  geoIPLoading,
  dashboard,
  links,
}: {
  geoIPStats?: GeoIPStatsResponse;
  geoIPLoading: boolean;
  dashboard?: DashboardSummary;
  links: DashboardLinks;
}) {
  const { t } = useTranslation('dashboard');
  const navigate = useNavigate();
  // A country opens the access logs of the same 24 hours filtered to it (#367), for those who may read them.
  const canReadLogs = links.logs() !== undefined;
  const countryName = useCountryName();

  // Requests without a country (private and LAN addresses, which GeoIP leaves
  // as "--") stay out of the country rows but count in their percentages, so
  // they get a row of their own (#367).
  const { filteredCountries, unknownTraffic } = useMemo(() => {
    const countries = geoIPStats?.data ?? [];
    const unknown = countries.filter((country) => !isCountryCode(country.country_code));
    return {
      filteredCountries: countries.filter((country) => isCountryCode(country.country_code)).slice(0, 10),
      unknownTraffic: {
        count: unknown.reduce((sum, country) => sum + country.count, 0),
        percentage: unknown.reduce((sum, country) => sum + country.percentage, 0),
      },
    };
  }, [geoIPStats?.data]);

  const rowClass = 'flex min-h-9 items-center justify-between gap-3 rounded-control-sm px-2';

  return (
    <div className="grid gap-4 @6xl:grid-cols-3">
      <Card as="section" padding="none" aria-label={t('geo.title')} className="@6xl:col-span-2">
        <CardHeader title={t('geo.title')} className="px-6 pt-6 pb-4" />
        <WorldMapVisualization data={geoIPStats?.data || []} isLoading={geoIPLoading} />
      </Card>

      <Card as="section" aria-label={t('geo.topCountries')} className="flex flex-col gap-3">
        <CardHeader
          title={t('geo.topCountries')}
          action={geoIPStats && t('geo.totalRequests', { count: formatNumber(geoIPStats.total_count) })}
        />
        {filteredCountries.length > 0 || unknownTraffic.count > 0 ? (
          <ul className="-mx-2 flex flex-col gap-0.5">
            {filteredCountries.map((country) => {
              const name = countryName(country.country_code, country.country);
              const row = (
                <>
                  <span className="flex min-w-0 items-center gap-2">
                    <CodeSlot>{country.country_code}</CodeSlot>
                    <span className="min-w-0 truncate text-fg">{name}</span>
                  </span>
                  <span className="flex shrink-0 items-center gap-1">
                    <Figures count={country.count} percentage={country.percentage} />
                    {canReadLogs && <IconChevronRight size={16} className="text-fg-subtle" />}
                  </span>
                </>
              );
              return (
                <li key={country.country_code}>
                  {canReadLogs ? (
                    <button
                      type="button"
                      onClick={() => {
                        const to = links.logs({ geo_country_code: country.country_code });
                        if (to) navigate(to);
                      }}
                      title={t('geo.showLogs', { country: name })}
                      className={`${rowClass} w-full text-start transition-[background-color] duration-150 ease-out hover:bg-hover`}
                    >
                      {row}
                    </button>
                  ) : (
                    <div className={rowClass}>{row}</div>
                  )}
                </li>
              );
            })}
            {unknownTraffic.count > 0 && (
              <li className={`${rowClass} mt-1 border-t border-subtle pt-1`}>
                <span className="flex min-w-0 items-center gap-2">
                  <CodeSlot>
                    <IconGlobe size={16} />
                  </CodeSlot>
                  <span className="min-w-0 truncate text-fg-muted">{t('geo.unknownTraffic')}</span>
                </span>
                <span className="flex shrink-0 items-center gap-1">
                  <Figures count={unknownTraffic.count} percentage={unknownTraffic.percentage} />
                  {/* Keeps the figures aligned with the clickable rows above. */}
                  {canReadLogs && <span aria-hidden="true" className="w-4" />}
                </span>
              </li>
            )}
          </ul>
        ) : dashboard?.top_countries && dashboard.top_countries.length > 0 ? (
          <ul className="flex flex-col gap-0.5">
            {dashboard.top_countries.slice(0, 10).map((country, i) => (
              <li key={i} className="flex min-h-9 items-center justify-between gap-3">
                {/* The hourly rollup's key: a two-letter code is shown by name, anything else as sent. */}
                <span className="min-w-0 truncate text-fg">{countryName(country.country, country.country)}</span>
                <Figures count={country.count} />
              </li>
            ))}
          </ul>
        ) : (
          <p className="py-4 text-center text-sm text-fg-subtle">{t('topLists.noData')}</p>
        )}
      </Card>
    </div>
  );
}
