import { useId, useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import {
  fetchLogFilterPresets,
  createLogFilterPreset,
  deleteLogFilterPreset,
} from '../../api/log-filter-presets'
import type { LogFilter, LogType } from '../../types/log'
import { Button, Input, Select, useConfirm } from '../ui'
import { usePermissions } from '../../hooks/usePermissions'

interface LogFilterPresetsProps {
  logType: LogType
  currentFilter: LogFilter
  onLoad: (filter: LogFilter) => void
}

// Save / load / delete named sets of log-viewer filters (#210), so an operator
// can e.g. keep a "hide internal subnet + monitoring host" filter and re-apply
// it in one click instead of re-typing the exclude filters each time.
export function LogFilterPresets({ logType, currentFilter, onLoad }: LogFilterPresetsProps) {
  const { t } = useTranslation(['logs', 'common'])
  // Presets are stored on the server: saving and deleting need logs:write.
  const { can } = usePermissions()
  const canWrite = can('logs:write')
  const noPermission = canWrite ? undefined : t('common:noPermission')
  const qc = useQueryClient()
  const [selectedId, setSelectedId] = useState('')
  const [saving, setSaving] = useState(false)
  const [name, setName] = useState('')
  const selectId = useId()
  const confirm = useConfirm()

  const { data: presets = [] } = useQuery({
    queryKey: ['log-filter-presets', logType],
    queryFn: () => fetchLogFilterPresets(logType),
  })

  const createMut = useMutation({
    mutationFn: () => createLogFilterPreset(name.trim(), logType, currentFilter),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['log-filter-presets', logType] })
      setSaving(false)
      setName('')
    },
  })

  const deleteMut = useMutation({
    mutationFn: (id: string) => deleteLogFilterPreset(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['log-filter-presets', logType] })
      setSelectedId('')
    },
  })

  const handleSelect = (id: string) => {
    setSelectedId(id)
    const p = presets.find((x) => x.id === id)
    if (p) onLoad(p.filter)
  }

  const handleDelete = async () => {
    const preset = presets.find((x) => x.id === selectedId)
    if (!preset) return
    const ok = await confirm({
      title: t('presets.deleteConfirm'),
      description: <strong className="break-all">{preset.name}</strong>,
      confirmLabel: t('presets.delete'),
      tone: 'danger',
    })
    if (ok) deleteMut.mutate(preset.id)
  }

  const cancelSave = () => {
    setSaving(false)
    setName('')
  }

  const error = createMut.error || deleteMut.error

  return (
    <div className="mb-4 flex flex-wrap items-center gap-2 border-b border-subtle pb-4">
      <label htmlFor={selectId} className="text-caption font-semibold text-fg-muted">
        {t('presets.label')}
      </label>

      <Select id={selectId} size="sm" value={selectedId} onChange={(e) => handleSelect(e.target.value)} className="w-auto min-w-44">
        <option value="">{t('presets.select')}</option>
        {presets.map((p) => (
          <option key={p.id} value={p.id}>
            {p.name}
          </option>
        ))}
      </Select>

      {selectedId && (
        <Button
          size="sm"
          variant="danger"
          onClick={handleDelete}
          loading={deleteMut.isPending}
          disabled={!canWrite}
          title={noPermission}
        >
          {t('presets.delete')}
        </Button>
      )}

      {saving ? (
        <>
          <Input
            size="sm"
            value={name}
            maxLength={100}
            autoFocus
            onChange={(e) => setName(e.target.value)}
            onKeyDown={(e) => {
              // Enter saves, Esc puts the field away (and stops there, so the panel stays open).
              if (e.key === 'Enter' && name.trim() && !createMut.isPending) createMut.mutate()
              if (e.key === 'Escape') {
                e.stopPropagation()
                cancelSave()
              }
            }}
            aria-label={t('presets.namePlaceholder')}
            placeholder={t('presets.namePlaceholder')}
            className="w-48"
          />
          <Button
            size="sm"
            variant="primary"
            disabled={!name.trim()}
            loading={createMut.isPending}
            onClick={() => createMut.mutate()}
          >
            {t('presets.confirmSave')}
          </Button>
          <Button size="sm" variant="ghost" onClick={cancelSave}>
            {t('presets.cancel')}
          </Button>
        </>
      ) : (
        <Button
          size="sm"
          onClick={() => setSaving(true)}
          disabled={!canWrite}
          title={noPermission}
        >
          {t('presets.save')}
        </Button>
      )}

      {error && (
        <p role="alert" className="w-full text-caption text-danger">
          {error.message}
        </p>
      )}
    </div>
  )
}
