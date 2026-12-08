import { useState } from 'react';
import { Badge } from '../Badge';
import { Button } from '../Button';
import { Chip } from '../Chip';
import { IconButton } from '../IconButton';
import {
  IconBan,
  IconChevronDown,
  IconCode,
  IconCopy,
  IconEdit,
  IconGlobe,
  IconLock,
  IconMore,
  IconPulse,
  IconShield,
  IconSplit,
  IconTrash,
  IconZap,
} from '../icons';
import { Menu, MenuItem, MenuSeparator } from '../Menu';
import { Notice } from '../Notice';
import { Tab, Tabs } from '../Tabs';
import { GallerySection, Row, Specimen } from './Specimen';

const tags = [
  ['all', '전체', null],
  ['dev', 'dev', 2],
  ['home', 'home', 2],
  ['media', 'media', 2],
  ['files', 'files', 1],
  ['game', 'game', 1],
] as const;

const hostTabs = [
  ['basic', '기본', <IconGlobe key="i" />],
  ['ssl', 'SSL/TLS', <IconLock key="i" />],
  ['security', '보안', <IconShield key="i" />],
  ['protection', '보호', <IconBan key="i" />],
  ['performance', '성능', <IconZap key="i" />],
  ['lb', '로드밸런싱', <IconSplit key="i" />],
  ['advanced', '고급', <IconCode key="i" />],
] as const;

export function DisplayDemo() {
  const [tag, setTag] = useState('all');
  const [tab, setTab] = useState('security');
  const [tab2, setTab2] = useState('certs');
  const [picked, setPicked] = useState('');

  return (
    <GallerySection id="display" title="Badges, chips, tabs, notices, menu">
      <div className="grid gap-4 lg:grid-cols-2">
        <Specimen title="Badge" note="Enabled features are neutral; colour tones are for state only.">
          <Row className="gap-2">
            <Badge>SSL</Badge>
            <Badge>HTTP/2</Badge>
            <Badge tone="accent">전역 설정</Badge>
            <Badge tone="success" dot>
              활성
            </Badge>
            <Badge tone="warning">만료 12일 전</Badge>
            <Badge tone="danger">발급 실패</Badge>
            <Badge className="tabular-nums">128</Badge>
          </Row>
        </Specimen>

        <Specimen title="Chip">
          <Row className="gap-1.5">
            {tags.map(([v, label, count]) => (
              <Chip key={v} selected={tag === v} count={count ?? undefined} onClick={() => setTag(v)}>
                {label}
              </Chip>
            ))}
          </Row>
          <Row className="gap-1.5">
            <Chip trailingIcon={<IconChevronDown />}>상태: 전체</Chip>
            <Chip trailingIcon={<IconChevronDown />}>업스트림: 전체</Chip>
            <Chip disabled>비활성</Chip>
          </Row>
        </Specimen>

        <Specimen title="Tabs (buttons, with icons — narrow the window to see the scroll cue)">
          <Tabs aria-label="호스트 설정">
            {hostTabs.map(([v, label, icon]) => (
              <Tab key={v} selected={tab === v} icon={icon} onClick={() => setTab(v)}>
                {label}
              </Tab>
            ))}
          </Tabs>
          <Tabs aria-label="인증서" overflow="scroll" className="max-w-72">
            {[
              ['certs', '인증서'],
              ['history', '발급·갱신 이력'],
              ['dns', 'DNS 프로바이더'],
              ['ddns', 'DDNS'],
            ].map(([v, label]) => (
              <Tab key={v} selected={tab2 === v} onClick={() => setTab2(v)}>
                {label}
              </Tab>
            ))}
          </Tabs>
          <Tabs kind="nav" aria-label="Links">
            <Tab as="a" href="#display" selected>
              링크 탭 (aria-current)
            </Tab>
            <Tab as="a" href="#controls">
              다른 경로
            </Tab>
          </Tabs>
        </Specimen>

        <Specimen title="Notice">
          <Notice tone="warning">WAF는 메모리 2GB 이상을 권장해요. 부족하면 nginx가 다시 시작될 수 있어요.</Notice>
          <Notice tone="info" icon={<IconShield />}>
            이 호스트는 전역 봇 필터 설정을 따르고 있어요.
          </Notice>
          <Notice tone="danger" action={<Button size="sm" variant="danger">다시 시도</Button>}>
            설정을 적용하지 못했어요. nginx 검사에서 오류가 났고, 이전 설정으로 되돌렸어요.
          </Notice>
          <Notice tone="success">인증서를 발급했어요.</Notice>
        </Specimen>

        <Specimen title="Menu" note="Portalled, so overflow parents cannot clip it. Arrow keys, Home/End, Esc, Tab, outside click.">
          <div className="flex items-center justify-between gap-3 overflow-hidden rounded-control bg-well px-3 py-2">
            <span className="text-sm text-fg-muted">overflow-hidden row → {picked || '…'}</span>
            <div className="flex gap-0.5">
              <IconButton variant="ghost" size="sm" aria-label="수정" icon={<IconEdit />} />
              <Menu trigger={<IconButton variant="ghost" size="sm" aria-label="더보기" icon={<IconMore />} />}>
                <MenuItem icon={<IconPulse />} onSelect={() => setPicked('연결 확인')}>
                  연결 확인
                </MenuItem>
                <MenuItem icon={<IconCopy />} onSelect={() => setPicked('복제')}>
                  복제
                </MenuItem>
                <MenuItem icon={<IconLock />} disabled>
                  비활성 항목
                </MenuItem>
                <MenuSeparator />
                <MenuItem icon={<IconTrash />} danger onSelect={() => setPicked('삭제')}>
                  삭제
                </MenuItem>
              </Menu>
            </div>
          </div>
          <div className="surface w-52 rounded-[14px] border border-transparent bg-raised p-1.5 shadow-raised" aria-hidden="true">
            <p className="px-2.5 pb-1 text-micro text-fg-subtle">Static preview</p>
            <div className="flex h-9 items-center gap-2.5 rounded-control-sm px-2.5 text-sm font-medium text-fg">
              <IconPulse size={18} className="text-fg-subtle" />
              연결 확인
            </div>
            <div className="flex h-9 items-center gap-2.5 rounded-control-sm bg-hover px-2.5 text-sm font-medium text-fg">
              <IconCopy size={18} className="text-fg-subtle" />
              복제 (hover)
            </div>
            <div className="mx-1 my-1.5 border-t border-subtle" />
            <div className="flex h-9 items-center gap-2.5 rounded-control-sm px-2.5 text-sm font-medium text-danger">
              <IconTrash size={18} />
              삭제
            </div>
          </div>
        </Specimen>
      </div>
    </GallerySection>
  );
}
