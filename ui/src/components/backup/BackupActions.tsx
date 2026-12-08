import { useId, useRef, useState, type DragEvent } from 'react';
import { useTranslation } from 'react-i18next';
import type { CreateBackupRequest } from '../../types/settings';
import { useDiscardGuard } from '../../hooks/useDiscardGuard';
import { formatBytes } from './format';
import { Button, Checkbox, Field, Input, ModalBody, ModalFooter, ModalHeader, ModalShell, Notice, cx } from '../ui';

interface CreateBackupModalProps {
  newBackup: CreateBackupRequest;
  setNewBackup: React.Dispatch<React.SetStateAction<CreateBackupRequest>>;
  isPending: boolean;
  /** Why the last attempt failed, shown above the buttons. */
  error?: string | null;
  onCreate: () => void;
  onClose: () => void;
}

export function CreateBackupModal({ newBackup, setNewBackup, isPending, error, onCreate, onClose }: CreateBackupModalProps) {
  const { t } = useTranslation(['settings', 'common']);
  const titleId = useId();
  // Esc and × ask before a typed description is thrown away; Cancel stays a plain close.
  const requestClose = useDiscardGuard(
    JSON.stringify(newBackup),
    onClose,
    { title: t('backupManager.createModal.discardConfirm'), confirmLabel: t('common:buttons.discard') },
    isPending,
  );

  return (
    <ModalShell isOpen onClose={requestClose} closeOnBackdrop={false} panelClassName="max-w-md" labelledById={titleId}>
      <ModalHeader
        titleId={titleId}
        title={t('backupManager.createModal.title')}
        onClose={requestClose}
        closeLabel={t('common:buttons.close')}
      />
      <ModalBody variant="surface">
        <div className="flex flex-col gap-3">
          <Checkbox
            checked={newBackup.includes_config}
            onChange={(e) => setNewBackup({ ...newBackup, includes_config: e.target.checked })}
            label={t('backupManager.createModal.includeConfig')}
          />
          <Checkbox
            checked={newBackup.includes_certificates}
            onChange={(e) => setNewBackup({ ...newBackup, includes_certificates: e.target.checked })}
            label={t('backupManager.createModal.includeCerts')}
          />
          <Checkbox
            checked={newBackup.includes_database}
            onChange={(e) => setNewBackup({ ...newBackup, includes_database: e.target.checked })}
            label={t('backupManager.createModal.includeDatabase')}
          />
        </div>

        <Field label={t('backupManager.createModal.description')}>
          <Input
            type="text"
            value={newBackup.description || ''}
            onChange={(e) => setNewBackup({ ...newBackup, description: e.target.value })}
            placeholder={t('backupManager.createModal.descriptionPlaceholder')}
          />
        </Field>

        {error && (
          <Notice role="alert" tone="danger">
            {error}
          </Notice>
        )}
      </ModalBody>
      <ModalFooter>
        <Button onClick={onClose}>{t('backupManager.buttons.cancel')}</Button>
        <Button variant="primary" onClick={onCreate} loading={isPending}>
          {isPending ? t('backupManager.buttons.creating') : t('backupManager.createBackup')}
        </Button>
      </ModalFooter>
    </ModalShell>
  );
}

interface UploadRestoreModalProps {
  uploadFile: File | null;
  /** Takes the chosen or dropped file; it rejects anything but a .tar.gz. */
  onFile: (file: File) => void;
  onUploadRestore: () => void;
  onClose: () => void;
  isPending: boolean;
}

export function UploadRestoreModal({ uploadFile, onFile, onUploadRestore, onClose, isPending }: UploadRestoreModalProps) {
  const { t } = useTranslation(['settings', 'common']);
  const titleId = useId();
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);
  const close = () => !isPending && onClose();

  const onDrop = (e: DragEvent) => {
    e.preventDefault();
    setDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) onFile(file);
  };

  return (
    <ModalShell isOpen onClose={close} closeOnBackdrop={false} panelClassName="max-w-md" labelledById={titleId} bodyScroll>
      <ModalHeader titleId={titleId} title={t('backupManager.uploadModal.title')} onClose={close} closeLabel={t('common:buttons.close')} />
      <ModalBody variant="surface">
        <Notice tone="warning">{t('backupManager.uploadModal.warning')}</Notice>

        <Field label={t('backupManager.uploadModal.selectFile')} htmlFor={`${titleId}-file`}>
          {() => (
            <>
              <input
                id={`${titleId}-file`}
                ref={fileInputRef}
                type="file"
                accept=".tar.gz"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  if (file) onFile(file);
                  e.target.value = '';
                }}
                className="sr-only"
                tabIndex={-1}
              />
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragging(true);
                }}
                onDragLeave={() => setDragging(false)}
                onDrop={onDrop}
                className={cx(
                  'flex w-full flex-col items-center gap-1 rounded-control border-2 border-dashed p-6 text-center',
                  'transition-[border-color,background-color] duration-150 ease-out hover:border-accent',
                  dragging ? 'border-accent bg-accent-subtle' : 'border-control',
                )}
              >
                {uploadFile ? (
                  <>
                    <span className="max-w-full truncate font-medium text-fg" title={uploadFile.name}>
                      {uploadFile.name}
                    </span>
                    <span className="text-sm text-fg-subtle">{formatBytes(uploadFile.size)}</span>
                  </>
                ) : (
                  <>
                    <span className="text-fg-muted">{t('backupManager.uploadModal.clickToSelect')}</span>
                    <span className="text-sm text-fg-subtle">{t('backupManager.uploadModal.dragAndDrop')}</span>
                  </>
                )}
              </button>
            </>
          )}
        </Field>

        <div className="text-sm text-fg-muted">
          <p className="mb-1 font-medium text-fg">{t('backupManager.uploadModal.restoreInfo')}</p>
          <ul className="list-inside list-disc space-y-0.5">
            <li>{t('backupManager.uploadModal.items.proxyHosts')}</li>
            <li>{t('backupManager.uploadModal.items.redirectHosts')}</li>
            <li>{t('backupManager.uploadModal.items.accessLists')}</li>
            <li>{t('backupManager.uploadModal.items.certificates')}</li>
            <li>{t('backupManager.uploadModal.items.wafConfig')}</li>
            <li>{t('backupManager.uploadModal.items.globalSettings')}</li>
          </ul>
        </div>
      </ModalBody>
      <ModalFooter>
        <Button onClick={close} disabled={isPending}>
          {t('backupManager.buttons.cancel')}
        </Button>
        <Button variant="danger" onClick={onUploadRestore} disabled={!uploadFile} loading={isPending}>
          {isPending ? t('backupManager.buttons.restoring') : t('backupManager.uploadRestore')}
        </Button>
      </ModalFooter>
    </ModalShell>
  );
}
