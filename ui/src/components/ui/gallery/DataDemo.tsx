import { useState } from 'react';
import { Badge } from '../Badge';
import { BrandMark } from '../BrandMark';
import { Button } from '../Button';
import { Card, CardHeader } from '../Card';
import { DataTable } from '../DataTable';
import { EmptyState } from '../EmptyState';
import { IconButton } from '../IconButton';
import * as Icons from '../icons';
import { List, ListRow, RowLink } from '../ListRow';
import { Meter } from '../Meter';
import { PageHeader } from '../PageHeader';
import { Pagination } from '../Pagination';
import { SearchInput } from '../SearchInput';
import { Section } from '../Section';
import { Select } from '../Select';
import { Skeleton } from '../Skeleton';
import { Spinner } from '../Spinner';
import { StatCard } from '../StatCard';
import { Switch } from '../Switch';
import { GallerySection, Row, Specimen } from './Specimen';

const hosts = [
  { name: 'photos.example.com', dest: 'https://192.0.2.15:8443', tag: 'media', ssl: true, on: true, feats: ['SSL', 'HTTP/2', 'WAF', 'WS', '취약점 차단'] },
  { name: 'app.example.com', dest: 'http://192.0.2.16:8080', tag: 'dev', ssl: false, on: true, feats: ['취약점 차단'] },
  {
    name: 'a-very-long-subdomain-name-for-testing.internal-services.example.com',
    dest: 'http://192.0.2.12:3000',
    tag: 'dev',
    ssl: true,
    on: true,
    feats: ['SSL', 'HTTP/3', 'WAF', 'WS', 'GeoIP', 'Bot', 'Rate', 'Fail2ban', 'Cache', 'Auth', 'SSO', '취약점 차단'],
  },
  { name: 'media.example.org', dest: 'http://192.0.2.15:8096', tag: 'media', ssl: true, on: false, feats: ['SSL'] },
];

const logs = [
  ['12-08 11:02:14', '192.0.2.52', 'GET', '/api/v1/status', '200', '27 ms'],
  ['12-08 11:02:11', '192.0.2.44', 'POST', '/login', '403', '3 ms'],
  ['12-08 11:01:58', '192.0.2.120', 'GET', '/wp-admin/install.php', '444', '1 ms'],
  ['12-08 11:01:40', '192.0.2.53', 'GET', '/assets/app.css', '304', '2 ms'],
];

const iconNames = Object.keys(Icons).filter((k) => k.startsWith('Icon')) as Array<keyof typeof Icons>;

export function DataDemo() {
  const [page, setPage] = useState(3);
  const [fav, setFav] = useState(true);

  return (
    <GallerySection id="data" title="Page, cards, lists, tables">
      <div className="flex flex-col gap-4 rounded-card border border-subtle bg-page p-4 sm:p-6">
        <PageHeader
          title="프록시 호스트"
          count={9}
          actions={
            <>
              <SearchInput className="w-full sm:w-60" aria-label="호스트 검색" placeholder="호스트 검색" />
              <Select aria-label="정렬" className="sm:w-[132px]" defaultValue="name">
                <option value="name">이름순</option>
                <option value="recent">최근 수정순</option>
              </Select>
              <Button variant="primary" leadingIcon={<Icons.IconPlus />}>
                호스트 추가
              </Button>
            </>
          }
        />
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <StatCard label="요청" value="641" caption="최근 24시간" />
          <StatCard label="대역폭" value="10.36" unit="MB" caption="최근 24시간" />
          <StatCard label="평균 응답 시간" value="27.1" unit="ms" caption="최근 24시간" />
          <StatCard label="오류율" value="6.71" unit="%" caption="최근 24시간" tone="warning" badge={<Badge tone="warning">주의</Badge>} />
        </div>
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <Card className="flex flex-col gap-4">
            <CardHeader title="호스트 시스템 자원" action="Linux · 가동 6일 15시간" />
            <Meter label="CPU" icon={<Icons.IconCpu />} value={18.9} detail="4코어" />
            <Meter label="메모리" icon={<Icons.IconServer />} value={49} detail="7.3 / 14.9 GB" />
            <Meter label="디스크" icon={<Icons.IconBox />} value={75.3} detail="334 / 467 GB" tone="warning" />
            <Meter label="스왑" value={96.2} tone="danger" />
          </Card>
          <Card className="flex flex-col gap-4">
            <CardHeader title="보안" description="차단 사유별 비율" action="최근 24시간" />
            <div className="flex h-2.5 gap-0.5 overflow-hidden rounded-full" role="img" aria-label="속도 제한 26, WAF 8, 봇 3, 차단된 IP 3">
              <i className="block h-full w-[65%] bg-data-1" />
              <i className="block h-full w-[20%] bg-data-2" />
              <i className="block h-full w-[7.5%] bg-data-3" />
              <i className="block h-full w-[7.5%] bg-data-4" />
            </div>
            <ul className="grid grid-cols-2 gap-3 text-caption text-fg-muted sm:grid-cols-4">
              {[
                ['26', '속도 제한', 'bg-data-1'],
                ['8', 'WAF', 'bg-data-2'],
                ['3', '봇', 'bg-data-3'],
                ['3', '차단된 IP', 'bg-data-4'],
              ].map(([n, l, c]) => (
                <li key={l} className="flex flex-col gap-0.5">
                  <b className="text-[1.0625rem] font-bold text-fg tabular-nums">{n}</b>
                  <span className="flex items-center gap-1.5">
                    <i className={`inline-block size-2 rounded-[2px] ${c}`} />
                    {l}
                  </span>
                </li>
              ))}
            </ul>
          </Card>
        </div>

        <List>
          {hosts.map((h) => (
            <ListRow key={h.name} className="grid grid-cols-[32px_minmax(0,1fr)_auto] gap-3 sm:grid-cols-[32px_minmax(0,1.5fr)_minmax(0,1.1fr)_72px_76px] sm:gap-4">
              <button
                type="button"
                aria-pressed={fav}
                aria-label="즐겨찾기"
                onClick={() => setFav(!fav)}
                className={`grid size-8 place-items-center rounded-control-sm ${fav && h.on ? 'text-warning' : 'text-fg-disabled'}`}
              >
                <Icons.IconStar size={18} fill={fav && h.on ? 'currentColor' : 'none'} />
              </button>
              <div className="min-w-0">
                <div className={`flex min-w-0 items-center gap-1.5 text-base leading-[1.35] font-semibold ${h.on ? 'text-fg' : 'text-fg-disabled'}`}>
                  {h.ssl && <Icons.IconLock size={15} strokeWidth={2.2} label="SSL" className={h.on ? 'text-success' : ''} />}
                  <span className="min-w-0 break-all">{h.name}</span>
                </div>
                <div className={`mt-0.5 flex flex-wrap items-center gap-2 text-sm ${h.on ? 'text-fg-subtle' : 'text-fg-disabled'}`}>
                  <span className="min-w-0 font-mono text-[0.8125rem] break-all">{h.dest}</span>
                  <Badge>{h.tag}</Badge>
                </div>
              </div>
              <div className="col-span-3 col-start-2 flex flex-wrap gap-1.5 sm:col-span-1 sm:col-start-auto">
                {h.feats.map((f) => (
                  <Badge key={f}>{f}</Badge>
                ))}
              </div>
              <span className={`hidden items-center gap-1.5 text-[0.8125rem] font-semibold sm:inline-flex ${h.on ? 'text-success' : 'text-fg-subtle'}`}>
                <i aria-hidden="true" className="size-1.5 rounded-full bg-current" />
                {h.on ? '활성' : '비활성'}
              </span>
              <div className="col-start-3 row-start-1 flex justify-end gap-0.5 sm:col-start-auto sm:row-start-auto">
                <IconButton variant="ghost" size="sm" aria-label="수정" icon={<Icons.IconEdit />} />
                <IconButton variant="ghost" size="sm" aria-label="더보기" icon={<Icons.IconMore />} />
              </div>
            </ListRow>
          ))}
        </List>
        <Pagination
          page={page}
          totalPages={12}
          onPageChange={setPage}
          summary={`${(page - 1) * 20 + 1}–${page * 20} / 231개`}
          labels={{ nav: '페이지', previous: '이전 쪽', next: '다음 쪽' }}
        />
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Specimen title="Section (rows) with RowLink">
          <div className="flex flex-col gap-3 rounded-section bg-page p-3">
            <Section
              title="Fail2ban"
              description="로그인 실패(401·403)가 반복되면 IP를 자동으로 차단해요"
              action={<Switch checked={fav} onChange={setFav} aria-label="Fail2ban" />}
            />
            <Section variant="rows">
              <RowLink summary="2개">우선 허용 IP</RowLink>
              <RowLink summary="켜짐">취약점 공격 차단</RowLink>
              <RowLink summary="사용 안 함">접근 목록</RowLink>
              <RowLink summary="전역 설정 따름">GeoIP 제한</RowLink>
            </Section>
          </div>
        </Specimen>
        <Specimen title="DataTable (dense) and default">
          <DataTable dense className="min-w-[560px]">
            <thead>
              <tr>
                <th>시간</th>
                <th>IP</th>
                <th>요청</th>
                <th className="text-end">상태</th>
              </tr>
            </thead>
            <tbody>
              {logs.map(([t, ip, m, path, st, ms]) => (
                <tr key={t}>
                  <td className="whitespace-nowrap tabular-nums text-fg-muted">{t}</td>
                  <td className="font-mono text-[0.8125rem]">{ip}</td>
                  <td className="max-w-56 break-all">
                    <span className="font-semibold">{m}</span> {path} <span className="text-fg-subtle tabular-nums">· {ms}</span>
                  </td>
                  <td className="text-end">
                    <Badge tone={st.startsWith('2') || st === '304' ? 'neutral' : 'danger'} className="tabular-nums">
                      {st}
                    </Badge>
                  </td>
                </tr>
              ))}
            </tbody>
          </DataTable>
          <DataTable>
            <thead>
              <tr>
                <th>호스트</th>
                <th className="text-end">요청</th>
              </tr>
            </thead>
            <tbody>
              {[
                ['photos.example.com', 424],
                ['cloud.example.com', 171],
                ['www.example.com', 43],
              ].map(([h, n]) => (
                <tr key={h}>
                  <td>{h}</td>
                  <td className="text-end font-bold tabular-nums">{n}</td>
                </tr>
              ))}
            </tbody>
          </DataTable>
        </Specimen>
        <Specimen title="EmptyState, Spinner, Skeleton">
          <EmptyState
            icon={<Icons.IconServer />}
            title="아직 프록시 호스트가 없어요"
            description="도메인과 업스트림 주소만 있으면 바로 만들 수 있어요."
            action={
              <Button variant="primary" leadingIcon={<Icons.IconPlus />}>
                호스트 추가
              </Button>
            }
          />
          <Row className="text-fg-muted">
            <Spinner label="불러오는 중" />
            <Spinner size={24} />
            <span className="text-accent">
              <Spinner size={20} />
            </span>
          </Row>
          <div className="flex flex-col gap-2">
            <Skeleton className="h-4 w-2/3" />
            <Skeleton className="h-4 w-1/2" />
            <Skeleton className="h-10 w-full" />
          </div>
        </Specimen>
        <Specimen title={`icons.tsx (${iconNames.length}) and BrandMark`}>
          <ul className="grid grid-cols-4 gap-2 sm:grid-cols-6">
            {iconNames.map((name) => {
              const Icon = Icons[name] as (p: Icons.IconProps) => React.JSX.Element;
              return (
                <li key={name} className="flex min-w-0 flex-col items-center gap-1 rounded-control-sm bg-well px-1 py-2.5 text-fg-muted">
                  <Icon />
                  <span className="w-full truncate text-center text-[0.6875rem] text-fg-subtle">{name.slice(4)}</span>
                </li>
              );
            })}
          </ul>
          <Row>
            <BrandMark />
            <BrandMark size={20} />
            <BrandMark size={48} />
            <span className="flex items-center gap-2.5">
              <BrandMark alt="" />
              <span>
                <b className="block text-[0.9375rem] leading-tight font-bold tracking-[-0.01em]">Nginx Proxy Guard</b>
                <small className="block text-micro font-medium text-fg-subtle">homelab</small>
              </span>
            </span>
          </Row>
        </Specimen>
      </div>
    </GallerySection>
  );
}
