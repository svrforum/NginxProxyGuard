import { useId, useMemo, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  createNotificationChannel,
  detectTelegramChats,
  testNotificationChannel,
  updateNotificationChannel,
} from '../../../api/notification'
import {
  TEMPLATE_PLACEHOLDERS,
  type NotificationChannel,
  type NotificationChannelRequest,
  type NotificationChannelType,
  type NotificationEvent,
  type TelegramChat,
} from '../../../types/notification'
import { useDiscardGuard } from '../../../hooks/useDiscardGuard'
import { CheckRow } from '../CheckRow'
import { browserZone, emptyForm, humanError, toForm } from './shared'
import {
  Badge,
  Button,
  Checkbox,
  Field,
  Input,
  ModalBody,
  ModalFooter,
  ModalHeader,
  ModalShell,
  Notice,
  Section,
  SegmentedControl,
  Select,
  cx,
} from '../../ui'

interface Props {
  /** The channel being edited, or null when creating a new one. */
  channel: NotificationChannel | null
  /** The catalogue the server enforces, so the form cannot offer a dead event. */
  events: NotificationEvent[]
  /** The zone the SERVER schedules the digest in, and whether it differs here. */
  serverZone: string
  zoneMismatch: boolean
  canWrite: boolean
  /** After a successful save, with the channel's name and whether it is new. */
  onSaved: (name: string, created: boolean) => void
  onClose: () => void
}

/**
 * The channel form (#221).
 *
 * It owns its own draft state rather than taking it from the list: the list
 * cares about which channels exist, the form cares about what one of them
 * should become, and keeping both in one component is what pushed the file past
 * the size the project allows.
 */
export function NotificationChannelForm({ channel, events, serverZone, zoneMismatch, canWrite, onSaved, onClose }: Props) {
  const { t } = useTranslation(['settings', 'common'])
  const tr = (k: string, o?: Record<string, unknown>) => String(t(k, o ?? {}))
  const qc = useQueryClient()
  const titleId = useId()
  const readOnly = !canWrite

  const editing = channel
  const [form, setForm] = useState<NotificationChannelRequest>(() => (channel ? toForm(channel) : emptyForm()))
  const [formError, setFormError] = useState('')
  const [chats, setChats] = useState<{ list: TelegramChat[]; error: string } | null>(null)
  const [detecting, setDetecting] = useState(false)
  const [testResult, setTestResult] = useState<{ id: string; ok: boolean; message: string } | null>(null)

  const save = useMutation({
    mutationFn: (payload: NotificationChannelRequest) =>
      editing ? updateNotificationChannel(editing.id, payload) : createNotificationChannel(payload),
    onMutate: () => setFormError(''),
    onSuccess: (_, payload) => {
      qc.invalidateQueries({ queryKey: ['notification-channels'] })
      onSaved(payload.name, !editing)
    },
    onError: (e: Error) => setFormError(humanError(e, tr)),
  })

  const requestClose = useDiscardGuard(
    JSON.stringify(form),
    onClose,
    { title: tr('notifications.discardConfirm'), confirmLabel: tr('common:buttons.discard') },
    save.isPending || readOnly,
  )

  const test = useMutation({
    mutationFn: (v: { id: string; event?: string }) => testNotificationChannel(v.id, v.event),
    onSuccess: (_r, v) => {
      setTestResult({ id: v.id, ok: true, message: tr('notifications.testSent') })
      qc.invalidateQueries({ queryKey: ['notification-channels'] })
      qc.invalidateQueries({ queryKey: ['notification-deliveries'] })
    },
    onError: (e: Error, v) => {
      setTestResult({ id: v.id, ok: false, message: humanError(e, tr) })
      qc.invalidateQueries({ queryKey: ['notification-channels'] })
      qc.invalidateQueries({ queryKey: ['notification-deliveries'] })
    },
  })

  const detect = async () => {
    setDetecting(true)
    setChats(null)
    try {
      const r = await detectTelegramChats(form.config.bot_token ?? '', editing?.id)
      setChats({ list: r.data ?? [], error: '' })
    } catch (e) {
      setChats({ list: [], error: e instanceof Error ? humanError(e, tr) : String(e) })
    } finally {
      setDetecting(false)
    }
  }

  const setConfig = (key: string, value: string) =>
    setForm((f) => ({ ...f, config: { ...f.config, [key]: value } }))

  type EventMode = 'off' | 'immediate' | 'digest'
  const modeOf = (key: string): EventMode =>
    form.events.includes(key) ? 'immediate' : form.digest_events.includes(key) ? 'digest' : 'off'

  // Three states rather than a checkbox: "send me this the moment it happens"
  // and "just mention it in the daily summary" are genuinely different answers,
  // and forcing both into one tick makes a busy channel the only option.
  const setEventMode = (key: string, mode: EventMode) =>
    setForm((f) => ({
      ...f,
      events: mode === 'immediate' ? [...new Set([...f.events, key])] : f.events.filter((e) => e !== key),
      digest_events: mode === 'digest' ? [...new Set([...f.digest_events, key])] : f.digest_events.filter((e) => e !== key),
      digest_enabled: mode === 'digest' ? true : f.digest_enabled,
    }))

  // Whether the form differs from what is stored. Only used to warn that a
  // preview will not reflect unsaved edits.
  const dirty = useMemo(
    () => (editing ? JSON.stringify(toForm(editing)) !== JSON.stringify(form) : true),
    [editing, form]
  )

  const sendNow = (event?: string) => {
    if (!editing) return
    setTestResult(null)
    test.mutate({ id: editing.id, event })
  }

  return (
    <ModalShell isOpen onClose={requestClose} closeOnBackdrop={false} panelClassName="max-w-2xl" labelledById={titleId} bodyScroll>
      {/* The form runs two to three screens tall, so its title and its Save
          button stay pinned and only the middle scrolls. */}
      <ModalHeader
        titleId={titleId}
        title={editing ? tr('notifications.editTitle') : tr('notifications.addTitle')}
        onClose={requestClose}
        closeLabel={tr('common:buttons.close')}
      />
      <form
        onSubmit={(e) => {
          e.preventDefault()
          save.mutate(form)
        }}
        className="flex min-h-0 flex-1 flex-col"
      >
        <ModalBody>
          {/* Without settings:write the channel is shown but locked, the send-now buttons included. */}
          <fieldset disabled={readOnly} className="m-0 flex min-w-0 flex-col gap-3 border-0 p-0">
            <Section title={tr('notifications.sections.channel')}>
              <div className="grid gap-4 sm:grid-cols-2">
                <Field label={tr('notifications.fields.name')}>
                  <Input data-testid="notify-name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
                </Field>
                <Field label={tr('notifications.fields.type')}>
                  <Select
                    data-testid="notify-type"
                    value={form.type}
                    onChange={(e) => setForm({ ...form, type: e.target.value as NotificationChannelType, config: {} })}
                  >
                    <option value="webhook">{tr('notifications.types.webhook')}</option>
                    <option value="discord">{tr('notifications.types.discord')}</option>
                    <option value="telegram">{tr('notifications.types.telegram')}</option>
                  </Select>
                </Field>
              </div>

              {/* What to do at the provider, before any field is filled in. The
                  bot token and chat id are not discoverable without this, and the
                  chat id is shown nowhere in Telegram's own interface. */}
              <div data-testid="notify-guide" className="flex flex-col gap-1.5 rounded-control bg-well px-4 py-3 text-sm">
                <p className="font-semibold text-fg">{tr(`notifications.guides.${form.type}.title`)}</p>
                <ol className="list-decimal space-y-1 ps-4 text-fg-muted">
                  {(t(`notifications.guides.${form.type}.steps`, { returnObjects: true, defaultValue: [] }) as unknown as string[]).map(
                    (line, i) => (
                      <li key={i}>{line}</li>
                    ),
                  )}
                </ol>
              </div>

              {form.type === 'telegram' ? (
                <>
                  <Field
                    label={tr('notifications.fields.botToken')}
                    hint={editing ? tr('notifications.fields.secretKeepHint') : tr('notifications.fields.botTokenHint')}
                  >
                    <Input
                      data-testid="notify-bot-token"
                      type="password"
                      autoComplete="new-password"
                      value={form.config.bot_token ?? ''}
                      onChange={(e) => setConfig('bot_token', e.target.value)}
                    />
                  </Field>
                  <Field label={tr('notifications.fields.chatId')} hint={tr('notifications.fields.chatIdHint')}>
                    {(control) => (
                      <div className="flex gap-2">
                        <div className="min-w-0 flex-1">
                          <Input
                            {...control}
                            data-testid="notify-chat-id"
                            className="font-mono"
                            value={form.config.chat_id ?? ''}
                            onChange={(e) => setConfig('chat_id', e.target.value)}
                          />
                        </div>
                        <Button
                          type="button"
                          data-testid="notify-detect-chat"
                          onClick={detect}
                          disabled={!(form.config.bot_token || editing)}
                          loading={detecting}
                        >
                          {detecting ? tr('notifications.detecting') : tr('notifications.detect')}
                        </Button>
                      </div>
                    )}
                  </Field>
                  {chats && (
                    <div data-testid="notify-chat-results">
                      {chats.error ? (
                        <Notice tone="danger" role="alert">
                          {chats.error}
                        </Notice>
                      ) : chats.list.length === 0 ? (
                        <Notice tone="warning">{tr('notifications.detectEmpty')}</Notice>
                      ) : (
                        <div className="flex flex-col gap-1.5">
                          <p className="text-caption text-fg-muted">{tr('notifications.detectPick')}</p>
                          <div className="flex flex-wrap gap-1.5">
                            {chats.list.map((c) => (
                              <Button key={c.id} type="button" size="sm" onClick={() => setConfig('chat_id', c.id)}>
                                <span className="font-semibold">{c.title || c.type}</span>
                                <span className="ms-1.5 font-mono text-caption text-fg-muted">{c.id}</span>
                              </Button>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                </>
              ) : (
                <>
                  <Field
                    label={form.type === 'discord' ? tr('notifications.fields.discordUrl') : tr('notifications.fields.webhookUrl')}
                    hint={form.type === 'discord' ? tr('notifications.fields.discordUrlHint') : tr('notifications.fields.webhookUrlHint')}
                  >
                    <Input
                      data-testid="notify-url"
                      className="font-mono"
                      value={form.config.url ?? ''}
                      onChange={(e) => setConfig('url', e.target.value)}
                    />
                  </Field>
                  {form.type === 'webhook' && (
                    <div className="grid gap-4 sm:grid-cols-2">
                      <Field label={tr('notifications.fields.payloadFormat')} hint={tr('notifications.fields.payloadFormatHint')}>
                        <Select
                          data-testid="notify-payload-format"
                          value={form.config['payload_format'] ?? 'json'}
                          onChange={(e) => setConfig('payload_format', e.target.value)}
                        >
                          <option value="json">{tr('notifications.payloadFormats.json')}</option>
                          <option value="text">{tr('notifications.payloadFormats.text')}</option>
                        </Select>
                      </Field>
                      <Field label={tr('notifications.fields.authHeader')} hint={tr('notifications.fields.authHeaderHint')}>
                        <Input
                          data-testid="notify-auth-header"
                          type="password"
                          autoComplete="new-password"
                          value={form.config['header_Authorization'] ?? ''}
                          onChange={(e) => setConfig('header_Authorization', e.target.value)}
                        />
                      </Field>
                    </div>
                  )}
                  <CheckRow
                    testId="notify-allow-private"
                    checked={form.allow_private_target}
                    onChange={(v) => setForm({ ...form, allow_private_target: v })}
                    label={tr('notifications.fields.allowPrivate')}
                    note={tr('notifications.fields.allowPrivateHint')}
                  />
                </>
              )}

              <Checkbox
                data-testid="notify-enabled"
                checked={form.enabled}
                onChange={(e) => setForm({ ...form, enabled: e.target.checked })}
                label={tr('notifications.fields.enabled')}
              />
            </Section>

            <Section title={tr('notifications.whatToSend')} description={tr('notifications.whatToSendHint')}>
              {/* The preview sends from the SAVED channel, so an operator who
                  edits the template and presses it to check receives the old
                  format — the exact loop the button exists to close. Say so
                  only when it is actually true. */}
              {dirty && editing && (
                <Notice data-testid="notify-dirty-preview" tone="warning">
                  {tr('notifications.previewUsesSaved')}
                </Notice>
              )}
              <ul data-testid="notify-event-list" className="flex flex-col divide-y divide-subtle">
                {events.map((ev) => {
                  const label = tr(`notifications.events.${ev.key}.label`, { defaultValue: ev.key })
                  return (
                    <li key={ev.key} className="flex flex-wrap items-center gap-x-3 gap-y-2 py-2.5">
                      <div className="min-w-0 flex-1 basis-56">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span
                            aria-hidden="true"
                            title={tr(`notifications.severity.${ev.severity}`)}
                            className={cx(
                              'size-2 shrink-0 rounded-full',
                              ev.severity === 'error' ? 'bg-danger' : ev.severity === 'warning' ? 'bg-warning' : 'bg-success',
                            )}
                          />
                          <span className="sr-only">{tr(`notifications.severity.${ev.severity}`)}:</span>
                          <span className="text-body font-medium text-fg">{label}</span>
                          {ev.batched && <Badge>{tr('notifications.batched')}</Badge>}
                        </div>
                        <p className="mt-0.5 text-caption text-fg-muted">
                          {tr(`notifications.events.${ev.key}.desc`, { defaultValue: '' })}
                        </p>
                      </div>

                      <div className="flex shrink-0 items-center gap-1">
                        <SegmentedControl
                          size="sm"
                          aria-label={label}
                          value={modeOf(ev.key)}
                          onChange={(m) => setEventMode(ev.key, m)}
                          disabled={readOnly}
                          options={(['off', 'immediate', 'digest'] as const).map((m) => ({
                            value: m,
                            label: <span data-testid={`notify-event-${ev.key}-${m}`}>{tr(`notifications.modes.${m}`)}</span>,
                          }))}
                        />
                        {editing && (
                          <Button
                            type="button"
                            size="sm"
                            variant="ghost"
                            data-testid={`notify-test-${ev.key}`}
                            onClick={() => sendNow(ev.key)}
                            title={tr('notifications.testThisEvent')}
                          >
                            {tr('notifications.testShort')}
                          </Button>
                        )}
                      </div>
                    </li>
                  )
                })}
              </ul>
              {testResult && (
                <Notice
                  data-testid="notify-inline-test-result"
                  tone={testResult.ok ? 'success' : 'danger'}
                  role={testResult.ok ? 'status' : 'alert'}
                >
                  {testResult.message}
                </Notice>
              )}

              <div className="grid items-start gap-4 sm:grid-cols-2">
                <div className="pt-1 sm:pt-8">
                  <Checkbox
                    data-testid="notify-digest"
                    checked={form.digest_enabled}
                    onChange={(e) => setForm({ ...form, digest_enabled: e.target.checked })}
                    label={tr('notifications.fields.digest')}
                  />
                </div>
                <Field
                  label={tr('notifications.fields.digestHour', { zone: serverZone })}
                  hint={zoneMismatch ? tr('notifications.fields.digestHourZoneMismatch', { server: serverZone, browser: browserZone }) : undefined}
                >
                  {(control) => (
                    <div className="w-28">
                      <Input
                        {...control}
                        data-testid="notify-digest-hour"
                        type="number"
                        min={0}
                        max={23}
                        value={form.digest_hour}
                        onChange={(e) => setForm({ ...form, digest_hour: Number(e.target.value) })}
                      />
                    </div>
                  )}
                </Field>
              </div>
              {editing && (
                <div>
                  <Button type="button" data-testid="notify-preview-digest" onClick={() => sendNow('digest.daily')}>
                    {tr('notifications.previewDigest')}
                  </Button>
                </div>
              )}
            </Section>

            <Section title={tr('notifications.sections.message')}>
              <div className="grid gap-4 sm:grid-cols-2">
                <Field label={tr('notifications.fields.language')} hint={tr('notifications.fields.languageHint')}>
                  <Select data-testid="notify-language" value={form.language} onChange={(e) => setForm({ ...form, language: e.target.value })}>
                    <option value="ko">한국어</option>
                    <option value="en">English</option>
                  </Select>
                </Field>
                <Field label={tr('notifications.fields.dashboardUrl')} hint={tr('notifications.fields.dashboardUrlHint')}>
                  <Input
                    data-testid="notify-dashboard-url"
                    className="font-mono"
                    value={form.dashboard_url}
                    onChange={(e) => setForm({ ...form, dashboard_url: e.target.value })}
                    placeholder="https://npg.example.com"
                  />
                </Field>
              </div>

              {/* A webhook has no formatting of its own to switch. */}
              {form.type !== 'webhook' && (
                <CheckRow
                  testId="notify-rich-format"
                  checked={form.rich_format}
                  onChange={(v) => setForm({ ...form, rich_format: v })}
                  label={tr('notifications.fields.richFormat')}
                  note={tr(`notifications.fields.richFormatHint.${form.type}`)}
                />
              )}

              <Field label={tr('notifications.fields.template')} hint={tr('notifications.fields.templateHint')}>
                <Input
                  data-testid="notify-template"
                  className="font-mono"
                  value={form.template}
                  onChange={(e) => setForm({ ...form, template: e.target.value })}
                  placeholder="{{event}} — {{host}} {{detail}}"
                />
              </Field>
              <div className="flex flex-col gap-2 rounded-control bg-well px-4 py-3">
                <p className="text-label font-semibold text-fg">{tr('notifications.placeholders')}</p>
                <p className="flex flex-wrap gap-1">
                  {TEMPLATE_PLACEHOLDERS.map((p) => (
                    <code key={p} className="rounded-badge bg-surface px-1.5 py-0.5 font-mono text-caption text-fg">
                      {`{{${p}}}`}
                    </code>
                  ))}
                </p>
                <p data-testid="notify-pii-note" className="text-caption text-warning">
                  {tr('notifications.piiNote')}
                </p>
              </div>
            </Section>
          </fieldset>
        </ModalBody>

        {/* The error lives beside Save, not at the top of the body. The form is
            two to three screens tall and Save is pinned, so an error rendered
            above the fold means clicking Save looks like nothing happened —
            which is exactly what a first Telegram attempt hits when the chat id
            is still blank. */}
        <ModalFooter>
          {formError && (
            <Notice data-testid="notification-form-error" tone="danger" role="alert" className="basis-full">
              {formError}
            </Notice>
          )}
          {readOnly && <p className="me-auto text-caption text-fg-subtle">{tr('common:noPermission')}</p>}
          <Button type="button" onClick={onClose}>
            {readOnly ? tr('common:buttons.close') : tr('common:buttons.cancel')}
          </Button>
          {canWrite && (
            <Button type="submit" variant="primary" loading={save.isPending}>
              {tr('common:buttons.save')}
            </Button>
          )}
        </ModalFooter>
      </form>
    </ModalShell>
  )
}

export default NotificationChannelForm
