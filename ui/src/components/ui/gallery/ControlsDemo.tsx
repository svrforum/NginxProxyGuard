import { useState } from 'react';
import { Button } from '../Button';
import { Checkbox } from '../Checkbox';
import { Field } from '../Field';
import { IconButton } from '../IconButton';
import { IconPlus, IconRefresh, IconTrash, IconChevronDown } from '../icons';
import { Input } from '../Input';
import { Radio } from '../Radio';
import { RadioCard } from '../RadioCard';
import { SearchInput } from '../SearchInput';
import { SegmentedControl } from '../SegmentedControl';
import { Select } from '../Select';
import { Switch } from '../Switch';
import { Textarea } from '../Textarea';
import { GallerySection, Row, Specimen } from './Specimen';

export function ControlsDemo() {
  const [q, setQ] = useState('photos');
  const [on, setOn] = useState(true);
  const [off, setOff] = useState(false);
  const [mode, setMode] = useState<'global' | 'custom' | 'off'>('custom');
  const [level, setLevel] = useState<'1' | '2' | '3' | '4'>('1');
  const [blockMode, setBlockMode] = useState('block');
  const [radio, setRadio] = useState('a');
  const [loading, setLoading] = useState(false);

  return (
    <GallerySection id="controls" title="Controls">
      <div className="grid gap-4 lg:grid-cols-2">
        <Specimen title="Button — variants (md)" note="32 · 40 · 48. Press shrinks to .96 only when motion is allowed. One primary per view.">
          <Row>
            <Button variant="primary" leadingIcon={<IconPlus />}>
              호스트 추가
            </Button>
            <Button>취소</Button>
            <Button variant="ghost">건너뛰기</Button>
            <Button variant="danger">삭제</Button>
            <Button variant="dangerSolid" leadingIcon={<IconTrash />}>
              영구 삭제
            </Button>
          </Row>
          <Row>
            <Button variant="primary" size="lg">
              저장하고 적용
            </Button>
            <Button size="sm">셀프 체크</Button>
            <Button size="sm" variant="ghost" trailingIcon={<IconChevronDown />}>
              더보기
            </Button>
            <IconButton aria-label="새로고침" icon={<IconRefresh />} />
            <IconButton size="sm" variant="ghost" aria-label="새로고침" icon={<IconRefresh />} />
            <IconButton size="lg" variant="primary" aria-label="추가" icon={<IconPlus />} />
          </Row>
          <Row>
            <Button variant="primary" disabled>
              저장
            </Button>
            <Button disabled>취소</Button>
            <Button variant="ghost" disabled>
              건너뛰기
            </Button>
            <Button variant="danger" disabled>
              삭제
            </Button>
            <Button
              variant="primary"
              loading={loading}
              onClick={() => {
                setLoading(true);
                setTimeout(() => setLoading(false), 1500);
              }}
            >
              {loading ? '저장 중' : '눌러서 로딩'}
            </Button>
          </Row>
          <Button variant="primary" block>
            block
          </Button>
        </Specimen>

        <Specimen title="Field + Input / Select / Textarea">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <Field label="도메인" hint="여러 개는 쉼표로 구분해요">
              <Input defaultValue="photos.example.com" />
            </Field>
            <Field label="프로토콜">
              <Select defaultValue="https">
                <option value="https">https</option>
                <option value="http">http</option>
              </Select>
            </Field>
            <Field label="포트" error="1부터 65535 사이의 숫자를 입력해 주세요.">
              <Input defaultValue="99999" inputMode="numeric" />
            </Field>
            <Field label="비활성 입력">
              <Input defaultValue="192.0.2.15" disabled />
            </Field>
            <Field label="작은 입력 (sm)">
              <Input size="sm" placeholder="192.0.2.0/24" />
            </Field>
            <Field label="작은 선택 (sm)">
              <Select size="sm" defaultValue="name">
                <option value="name">이름순</option>
                <option value="recent">최근 수정순</option>
              </Select>
            </Field>
          </div>
          <Field label="고급 설정" hint="nginx location 블록에 그대로 들어가요">
            <Textarea placeholder="proxy_read_timeout 60s;" />
          </Field>
          <Row>
            <SearchInput
              className="w-64"
              aria-label="호스트 검색"
              placeholder="호스트 검색"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              onClear={() => setQ('')}
              clearLabel="검색어 지우기"
            />
            <SearchInput className="w-48" size="sm" aria-label="필터" placeholder="필터 (sm)" />
          </Row>
        </Specimen>

        <Specimen title="Switch, Checkbox, Radio" note="Switch off keeps a 1px control ring (3.1:1 on a surface).">
          <Row className="gap-6">
            <Switch checked={on} onChange={setOn} label={on ? '켜짐' : '꺼짐'} />
            <Switch checked={off} onChange={setOff} aria-label="HTTP/3" />
            <Switch checked disabled label="비활성 (켜짐)" />
            <Switch checked={false} disabled label="비활성 (꺼짐)" />
          </Row>
          <Row className="gap-6">
            <Checkbox label="내부 IP 포함" defaultChecked />
            <Checkbox label="압축 로그 포함" />
            <Checkbox label="비활성" disabled defaultChecked />
            <Checkbox aria-label="행 선택" />
          </Row>
          <Row className="gap-6" >
            <Radio name="g-radio" label="HTTP-01" checked={radio === 'a'} onChange={() => setRadio('a')} />
            <Radio name="g-radio" label="DNS-01" checked={radio === 'b'} onChange={() => setRadio('b')} />
            <Radio name="g-radio-x" label="비활성" disabled />
          </Row>
        </Specimen>

        <Specimen title="SegmentedControl and RadioCard">
          <SegmentedControl
            aria-label="WAF 설정 방식"
            value={mode}
            onChange={setMode}
            options={[
              { value: 'global', label: '전역 설정 따름' },
              { value: 'custom', label: '직접 설정' },
              { value: 'off', label: '끔' },
            ]}
          />
          <Field label="민감도 수준" group hint="높을수록 더 민감하게 잡아요. 일반 사이트는 PL1을 권장해요.">
            <SegmentedControl
              block
              value={level}
              onChange={setLevel}
              options={[
                { value: '1', label: 'PL1 표준' },
                { value: '2', label: 'PL2 중간' },
                { value: '3', label: 'PL3 높음' },
                { value: '4', label: 'PL4 최대', disabled: true },
              ]}
            />
          </Field>
          <SegmentedControl
            size="sm"
            aria-label="Small"
            value={mode}
            onChange={setMode}
            options={[
              { value: 'global', label: 'Follow global settings for this host' },
              { value: 'custom', label: 'Custom' },
              { value: 'off', label: 'Off' },
            ]}
          />
          <Field label="모드" group>
            <div role="radiogroup" className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <RadioCard
                name="g-mode"
                value="block"
                checked={blockMode === 'block'}
                onChange={() => setBlockMode('block')}
                title="차단"
                description="공격 요청을 막아요"
              />
              <RadioCard
                name="g-mode"
                value="detect"
                checked={blockMode === 'detect'}
                onChange={() => setBlockMode('detect')}
                title="탐지"
                description="막지 않고 기록만 해요"
              />
            </div>
          </Field>
        </Specimen>
      </div>
    </GallerySection>
  );
}
