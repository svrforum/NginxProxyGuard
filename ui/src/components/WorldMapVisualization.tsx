import { useEffect, useMemo, memo, useState, type ComponentProps } from "react";
import { useTranslation } from "react-i18next";
import {
  ComposableMap,
  Geographies,
  Geography,
  Marker,
  ZoomableGroup,
  useZoomPanContext,
} from "react-simple-maps";
import {
  COUNTRY_REGIONS,
  DOT_COORDINATES,
  featureToISO2,
} from "./worldMapCountries";
import { useChartColors, type ChartColors } from "../utils/chartColors";
import { useCountryName } from "../utils/countryName";
import { Spinner } from "./ui";

// react-simple-maps v5 re-exports `Geography` as a component only, so the
// feature type is taken from the component's own props rather than imported.
type GeographyType = ComponentProps<typeof Geography>["geography"];
// The types list only GeoJSON for `geography`, but at runtime react-simple-maps
// converts a TopoJSON topology with topojson-client, as it did when it fetched
// the same file from a URL.
type MapSource = ComponentProps<typeof Geographies>["geography"];

interface GeoData {
  country_code: string;
  country: string;
  count: number;
  lat: number;
  lng: number;
  percentage: number;
}

interface WorldMapVisualizationProps {
  data: GeoData[];
  isLoading?: boolean;
}

// World map TopoJSON from the bundled world-atlas package (pinned to the
// 2.0.2 that the old jsdelivr URL served); feature ids are zero-padded ISO
// 3166-1 numeric codes. It used to be fetched from a CDN at runtime, which left
// the map empty on offline or filtered networks. Loaded on demand so its
// ~108 KB stays out of the main chunk; every mount shares one load, and a
// failed load is retried on the next mount.
let worldAtlas: Promise<MapSource> | undefined;
function loadWorldAtlas() {
  worldAtlas ??= import("world-atlas/countries-110m.json").then(
    (module) => module.default as unknown as MapSource,
    (error: unknown) => {
      worldAtlas = undefined;
      throw error;
    },
  );
  return worldAtlas;
}

// Region ids (from worldMapCountries) to their dashboard.json label keys.
const REGION_LABEL_KEYS: Record<string, string> = {
  "north-america": "geo.regions.northAmerica",
  "south-america": "geo.regions.southAmerica",
  europe: "geo.regions.europe",
  russia: "geo.regions.russia",
  africa: "geo.regions.africa",
  "middle-east": "geo.regions.middleEast",
  asia: "geo.regions.asia",
  oceania: "geo.regions.oceania",
};

const REGIONS = [
  "north-america",
  "south-america",
  "europe",
  "russia",
  "africa",
  "middle-east",
  "asia",
  "oceania",
];

// Intensity steps on the data ramp (strongest = data-1). Land without traffic
// is the grid grey. The same three steps are drawn in the legend. Counts, not
// rounded percentages, so a country with a handful of requests is not drawn
// as if it had none.
function intensityColor(
  count: number,
  maxCount: number,
  colors: ChartColors,
): string {
  if (count <= 0) return colors.grid;
  const ratio = maxCount > 0 ? count / maxCount : 0;
  if (ratio >= 0.6) return colors.data[0];
  if (ratio >= 0.3) return colors.data[1];
  return colors.data[2];
}

function formatCount(count: number): string {
  return count >= 1000 ? `${(count / 1000).toFixed(1)}K` : String(count);
}

interface RegionRowProps {
  label: string;
  color: string;
  percentage: number;
  count: number;
}

function RegionRow({ label, color, percentage, count }: RegionRowProps) {
  return (
    <li className="flex flex-col gap-1">
      <div className="flex items-center justify-between gap-2 text-caption">
        <span className="flex min-w-0 items-center gap-2">
          <span
            aria-hidden="true"
            className="size-2 shrink-0 rounded-[2px]"
            style={{ backgroundColor: color }}
          />
          <span className="min-w-0 truncate font-medium text-fg-muted">{label}</span>
        </span>
        <span className="shrink-0 font-semibold text-fg tabular-nums">
          {formatCount(count)}
          <span className="ms-1.5 font-normal text-fg-subtle">{percentage.toFixed(0)}%</span>
        </span>
      </div>
      <div className="h-1 overflow-hidden rounded-full bg-chip">
        <div
          className="h-full rounded-full"
          style={{ width: `${Math.min(percentage, 100)}%`, backgroundColor: color }}
        />
      </div>
    </li>
  );
}

type CursorPosition = Pick<MouseEvent, "clientX" | "clientY">;

interface CountryDotsProps {
  countries: GeoData[];
  maxCount: number;
  colors: ChartColors;
  onEnter: (country: GeoData, cursor: CursorPosition) => void;
  onLeave: () => void;
}

// Dots for the countries in DOT_COORDINATES. Radius and outline are divided by
// the zoom level, so a dot keeps its size on screen and close neighbours such
// as Hong Kong and Macao separate as the map zooms in.
function CountryDots({
  countries,
  maxCount,
  colors,
  onEnter,
  onLeave,
}: CountryDotsProps) {
  const { k } = useZoomPanContext();
  return (
    <>
      {countries.map((country) => (
        <Marker
          key={country.country_code}
          coordinates={DOT_COORDINATES[country.country_code.toUpperCase()]}
        >
          <circle
            r={4 / k}
            fill={intensityColor(country.count, maxCount, colors)}
            stroke={colors.surface}
            strokeWidth={1 / k}
            onMouseEnter={(evt) => onEnter(country, evt)}
            onMouseLeave={onLeave}
            className="cursor-pointer outline-none hover:[stroke:var(--text-fg)]"
          />
        </Marker>
      ))}
    </>
  );
}

function WorldMapVisualization({
  data,
  isLoading,
}: WorldMapVisualizationProps) {
  const { t } = useTranslation("dashboard");
  const colors = useChartColors();
  const countryName = useCountryName();
  const [topology, setTopology] = useState<MapSource | null>(null);
  const [tooltipContent, setTooltipContent] = useState("");

  useEffect(() => {
    let active = true;
    // On failure the map keeps its frame and dots; the region list beside it
    // and the country list still carry every figure.
    loadWorldAtlas().then(
      (loaded) => {
        if (active) setTopology(loaded);
      },
      () => undefined,
    );
    return () => {
      active = false;
    };
  }, []);
  const [tooltipPosition, setTooltipPosition] = useState({ x: 0, y: 0 });

  // Create a map of country data by ISO2 code (directly from API)
  const countryDataMap = useMemo(() => {
    const map: Record<string, GeoData> = {};
    data.forEach((d) => {
      if (d.country_code) {
        map[d.country_code.toUpperCase()] = d;
      }
    });
    return map;
  }, [data]);

  // The busiest country sets the top of the scale. LAN and unknown traffic is
  // left out: it is not on the map, and when it was most of the traffic it
  // pushed every country into the lowest step (#437).
  const maxCount = useMemo(() => {
    return Math.max(
      0,
      ...data
        .filter((d) => COUNTRY_REGIONS[d.country_code?.toUpperCase()])
        .map((d) => d.count),
    );
  }, [data]);

  // Countries with traffic that the map has no shape for, shown as dots
  const dotCountries = useMemo(
    () =>
      data.filter(
        (d) => d.count > 0 && DOT_COORDINATES[d.country_code?.toUpperCase()],
      ),
    [data],
  );

  const regionData = useMemo(() => {
    const result: Record<string, { count: number; percentage: number }> = {};
    REGIONS.forEach((region) => {
      result[region] = { count: 0, percentage: 0 };
    });
    data.forEach((country) => {
      const region = COUNTRY_REGIONS[country.country_code?.toUpperCase()];
      if (region && result[region]) {
        result[region].count += country.count;
        result[region].percentage += country.percentage;
      }
    });
    return result;
  }, [data]);

  // What no region holds: private and LAN addresses, which GeoIP leaves as
  // "--", and codes such as EU. The regions alone did not add up to 100% (#367).
  const unknownTraffic = useMemo(() => {
    const unknown = data.filter(
      (d) => !COUNTRY_REGIONS[d.country_code?.toUpperCase()],
    );
    return {
      count: unknown.reduce((sum, d) => sum + d.count, 0),
      percentage: unknown.reduce((sum, d) => sum + d.percentage, 0),
    };
  }, [data]);

  const maxRegionCount = useMemo(() => {
    return Math.max(0, ...Object.values(regionData).map((r) => r.count));
  }, [regionData]);

  const totalRequests = useMemo(() => {
    return data.reduce((sum, d) => sum + d.count, 0);
  }, [data]);

  const sortedRegions = useMemo(() => {
    return Object.entries(regionData)
      .filter(([, d]) => d.count > 0)
      .sort((a, b) => b[1].count - a[1].count);
  }, [regionData]);

  const showTooltip = (country: GeoData, cursor: CursorPosition) => {
    setTooltipContent(
      `${countryName(country.country_code, country.country)}: ${country.count.toLocaleString()} (${country.percentage.toFixed(1)}%)`,
    );
    setTooltipPosition({ x: cursor.clientX, y: cursor.clientY });
  };
  const hideTooltip = () => setTooltipContent("");

  if (isLoading) {
    return (
      <div className="grid min-h-72 place-items-center text-fg-subtle">
        <Spinner size={24} label={t("common:status.loading")} />
      </div>
    );
  }

  return (
    <div className="@container">
      <div className="flex flex-col @2xl:flex-row">
        {/* Map. Mouse only: the same figures are in the region list here and
            the country list next to the card, so the shapes are kept out of
            the tab order (react-simple-maps makes each of ~180 focusable). */}
        <div className="relative min-w-0 flex-1 px-2 pb-2 @2xl:px-4 @2xl:pb-4">
          <ComposableMap
            projection="geoMercator"
            width={800}
            height={450}
            projectionConfig={{
              scale: 120,
              center: [0, 30],
            }}
            role="img"
            aria-label={t("geo.title")}
            style={{ width: "100%", height: "auto", display: "block" }}
          >
            <ZoomableGroup>
              {topology && (
                <Geographies geography={topology}>
                  {({ geographies }: { geographies: GeographyType[] }) =>
                    geographies.map((geo: GeographyType) => {
                      const iso2 = featureToISO2(geo.id, geo.properties?.name);
                      const countryData = iso2 ? countryDataMap[iso2] : undefined;
                      const hasData = countryData && countryData.count > 0;
                      const color = hasData
                        ? intensityColor(countryData.count, maxCount, colors)
                        : colors.grid;

                      return (
                        <Geography
                          key={geo.rsmKey}
                          geography={geo}
                          tabIndex={-1}
                          fill={color}
                          stroke={colors.surface}
                          strokeWidth={0.5}
                          onMouseEnter={(evt) => {
                            if (hasData && countryData) {
                              showTooltip(countryData, evt);
                            }
                          }}
                          onMouseLeave={hideTooltip}
                          className={
                            hasData
                              ? "cursor-pointer outline-none hover:[stroke:var(--text-fg)]"
                              : "outline-none"
                          }
                        />
                      );
                    })
                  }
                </Geographies>
              )}
              <CountryDots
                countries={dotCountries}
                maxCount={maxCount}
                colors={colors}
                onEnter={showTooltip}
                onLeave={hideTooltip}
              />
            </ZoomableGroup>
          </ComposableMap>

          {/* Tooltip */}
          {tooltipContent && (
            <div
              className="pointer-events-none fixed z-50 rounded-control-sm bg-inverse px-2.5 py-1.5 text-caption text-on-inverse shadow-raised"
              style={{
                left: tooltipPosition.x + 10,
                top: tooltipPosition.y - 34,
              }}
            >
              {tooltipContent}
            </div>
          )}
        </div>

        {/* Stats panel */}
        <div className="flex flex-col gap-4 border-t border-subtle px-6 py-5 @2xl:w-56 @2xl:border-t-0 @2xl:border-s @2xl:px-5 @2xl:py-0 @2xl:pb-5">
          <h3 className="text-label text-fg-muted">{t("geo.subtitle")}</h3>

          {sortedRegions.length > 0 || unknownTraffic.count > 0 ? (
            <ul className="flex flex-col gap-3">
              {sortedRegions.map(([regionId, region]) => (
                <RegionRow
                  key={regionId}
                  label={t(REGION_LABEL_KEYS[regionId])}
                  color={intensityColor(region.count, maxRegionCount, colors)}
                  percentage={region.percentage}
                  count={region.count}
                />
              ))}
              {unknownTraffic.count > 0 && (
                <RegionRow
                  label={t("geo.unknownTraffic")}
                  color={colors.data[3]}
                  percentage={unknownTraffic.percentage}
                  count={unknownTraffic.count}
                />
              )}
            </ul>
          ) : (
            <p className="py-2 text-caption text-fg-subtle">{t("topLists.noData")}</p>
          )}

          {/* Legend */}
          <div className="mt-auto flex flex-col gap-1.5 border-t border-subtle pt-4">
            <span className="text-caption text-fg-subtle">{t("geo.intensity")}</span>
            <div className="flex gap-0.5" aria-hidden="true">
              {[colors.grid, colors.data[2], colors.data[1], colors.data[0]].map((color, i) => (
                <span
                  key={i}
                  className="h-2 flex-1 first:rounded-s-full last:rounded-e-full"
                  style={{ backgroundColor: color }}
                />
              ))}
            </div>
            <div className="flex justify-between text-micro font-normal text-fg-subtle">
              <span>{t("geo.low")}</span>
              <span>{t("geo.high")}</span>
            </div>
          </div>

          {/* Total */}
          {totalRequests > 0 && (
            <div className="flex items-baseline justify-between gap-2 border-t border-subtle pt-4">
              <span className="text-caption text-fg-subtle">{t("geo.legendTotal")}</span>
              <span className="text-title-2 text-fg tabular-nums">{formatCount(totalRequests)}</span>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export default memo(WorldMapVisualization);
