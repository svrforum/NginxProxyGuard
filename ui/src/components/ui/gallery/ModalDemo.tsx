import { useState, type ReactNode } from 'react';
import { ModalShell } from '../../common/ModalShell';
import { Badge } from '../Badge';
import { Button } from '../Button';
import { Field } from '../Field';
import { IconBan, IconCode, IconGlobe, IconLock, IconShield, IconSplit, IconZap } from '../icons';
import { Input } from '../Input';
import { ModalBody, ModalFooter, ModalHeader, ModalTabs } from '../Modal';
import { Notice } from '../Notice';
import { RadioCard } from '../RadioCard';
import { RowLink } from '../ListRow';
import { Section } from '../Section';
import { SegmentedControl } from '../SegmentedControl';
import { Switch } from '../Switch';
import { Tab } from '../Tabs';
import { GallerySection, Row } from './Specimen';

const tabs = [
  ['basic', '기본', <IconGlobe key="i" />],
  ['ssl', 'SSL/TLS', <IconLock key="i" />],
  ['security', '보안', <IconShield key="i" />],
  ['protection', '보호', <IconBan key="i" />],
  ['performance', '성능', <IconZap key="i" />],
  ['lb', '로드밸런싱', <IconSplit key="i" />],
  ['advanced', '고급', <IconCode key="i" />],
] as const;

function HostFormContent({ onClose, titleId }: { onClose: () => void; titleId: string }) {
  const [tab, setTab] = useState('security');
  const [enabled, setEnabled] = useState(true);
  const [waf, setWaf] = useState<'global' | 'custom' | 'off'>('custom');
  const [mode, setMode] = useState('block');
  const [level, setLevel] = useState<'1' | '2' | '3' | '4'>('1');
  const [bots, setBots] = useState({ bad: true, ai: true, search: true, odd: false });
  return (
    <>
      <ModalHeader
        title="프록시 호스트 수정"
        subtitle="photos.example.com"
        titleId={titleId}
        onClose={onClose}
        closeLabel="닫기"
      >
        <Badge tone={enabled ? 'success' : 'neutral'} dot>
          {enabled ? '활성' : '비활성'}
        </Badge>
        <Switch checked={enabled} onChange={setEnabled} aria-label="호스트 활성화" />
      </ModalHeader>
      <ModalTabs aria-label="호스트 설정">
        {tabs.map(([v, label, icon]) => (
          <Tab key={v} selected={tab === v} icon={icon} onClick={() => setTab(v)}>
            {label}
          </Tab>
        ))}
      </ModalTabs>
      <ModalBody>
        <Section
          title="WAF (웹 방화벽)"
          description="ModSecurity로 공격 요청을 걸러요"
          action={
            <SegmentedControl
              aria-label="WAF 설정 방식"
              value={waf}
              onChange={setWaf}
              options={[
                { value: 'global', label: '전역 설정 따름' },
                { value: 'custom', label: '직접 설정' },
                { value: 'off', label: '끔' },
              ]}
            />
          }
        >
          <Notice tone="warning">WAF는 메모리 2GB 이상을 권장해요. 부족하면 nginx가 다시 시작될 수 있어요.</Notice>
          <Field label="모드" group>
            <div role="radiogroup" className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <RadioCard name="m-mode" checked={mode === 'block'} onChange={() => setMode('block')} title="차단" description="공격 요청을 막아요" />
              <RadioCard name="m-mode" checked={mode === 'detect'} onChange={() => setMode('detect')} title="탐지" description="막지 않고 기록만 해요" />
            </div>
          </Field>
          <Field label="민감도 수준" group hint="높을수록 더 민감하게 잡아요. 일반 사이트는 PL1을 권장해요.">
            <SegmentedControl
              block
              value={level}
              onChange={setLevel}
              options={[
                { value: '1', label: 'PL1 표준' },
                { value: '2', label: 'PL2 중간' },
                { value: '3', label: 'PL3 높음' },
                { value: '4', label: 'PL4 최대' },
              ]}
            />
          </Field>
          <Field label="이상 임계값">
            <Input type="number" defaultValue={5} min={3} max={12} className="max-w-32" />
          </Field>
        </Section>
        <Section title="봇 필터" description="봇 목록은 설정 › 봇 필터에서 관리해요">
          <div className="grid grid-cols-1 gap-x-7 gap-y-3.5 sm:grid-cols-2">
            {(
              [
                ['bad', '악성 봇 차단', '알려진 악성 봇을 막아요'],
                ['ai', 'AI 봇 차단', 'AI 학습용 봇을 막아요'],
                ['search', '검색엔진 허용', 'Google, Bing 같은 검색 봇은 통과시켜요'],
                ['odd', '의심스러운 클라이언트 차단', '비정상적인 요청 패턴을 막아요'],
              ] as const
            ).map(([k, t, d]) => (
              <SwitchRow key={k} title={t} description={d}>
                <Switch checked={bots[k]} onChange={(v) => setBots({ ...bots, [k]: v })} aria-label={t} />
              </SwitchRow>
            ))}
          </div>
        </Section>
        <Section variant="rows">
          <RowLink summary="2개">우선 허용 IP</RowLink>
          <RowLink summary="켜짐">취약점 공격 차단</RowLink>
          <RowLink summary="전역 설정 따름">GeoIP 제한</RowLink>
        </Section>
      </ModalBody>
      <ModalFooter>
        <Button onClick={onClose}>취소</Button>
        <Button variant="primary" onClick={onClose}>
          저장
        </Button>
      </ModalFooter>
    </>
  );
}

function SwitchRow({ title, description, children }: { title: string; description: string; children: ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-3">
      <span className="min-w-0">
        <b className="block text-[0.9375rem] leading-[1.35] font-semibold text-fg">{title}</b>
        <small className="block text-caption text-fg-subtle">{description}</small>
      </span>
      {children}
    </div>
  );
}

export function ModalDemo() {
  const [open, setOpen] = useState(false);
  const [confirm, setConfirm] = useState(false);
  return (
    <GallerySection id="modal" title="Modal">
      <Row>
        <Button variant="primary" onClick={() => setOpen(true)}>
          호스트 수정 창 열기
        </Button>
        <Button variant="danger" onClick={() => setConfirm(true)}>
          삭제 확인 창 열기
        </Button>
      </Row>
      <div className="rounded-card bg-scrim p-4 sm:p-10">
        <div className="surface mx-auto flex max-w-[780px] flex-col overflow-hidden rounded-modal border border-transparent bg-surface shadow-modal">
          <HostFormContent onClose={() => undefined} titleId="gallery-preview-title" />
        </div>
      </div>
      <ModalShell isOpen={open} onClose={() => setOpen(false)} panelClassName="max-w-3xl" labelledById="gallery-modal-title" closeOnBackdrop={false} bodyScroll>
        <HostFormContent onClose={() => setOpen(false)} titleId="gallery-modal-title" />
      </ModalShell>
      <ModalShell isOpen={confirm} onClose={() => setConfirm(false)} panelClassName="max-w-md" labelledById="gallery-confirm-title">
        <ModalHeader title="호스트를 삭제할까요?" titleId="gallery-confirm-title" />
        <ModalBody variant="surface">
          <p className="text-fg-muted">photos.example.com 설정과 인증서 연결이 지워져요. 되돌릴 수 없어요.</p>
        </ModalBody>
        <ModalFooter>
          <Button onClick={() => setConfirm(false)}>취소</Button>
          <Button variant="dangerSolid" onClick={() => setConfirm(false)}>
            삭제
          </Button>
        </ModalFooter>
      </ModalShell>
    </GallerySection>
  );
}
