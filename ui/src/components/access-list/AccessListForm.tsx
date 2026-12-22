import { useId, useRef, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import type { AccessList } from '../../types/access';
import { useDiscardGuard } from '../../hooks/useDiscardGuard';
import { DnsLoginBypassWarning } from '../common/dns/DnsLoginBypassWarning';
import { Button, Checkbox, Field, Input, ModalBody, ModalFooter, ModalHeader, ModalShell, Notice, Section } from '../ui';
import { AccessRuleRows } from './AccessRuleRows';
import { AuthUserRows } from './AuthUserRows';
import { HelpLabel } from './HelpLabel';
import { LegacyRuleRows } from './LegacyRuleRows';
import { useAccessListForm, type AccessListSaved } from './useAccessListForm';

interface AccessListFormProps {
  accessList: AccessList | null;
  onClose: () => void;
  onSaved: (result: AccessListSaved) => void;
}

export function AccessListForm({ accessList, onClose, onSaved }: AccessListFormProps) {
  const { t } = useTranslation(['accessControl', 'common']);
  const form = useAccessListForm(accessList, onSaved);
  const bypass = accessList?.login_bypass_hosts;
  const titleId = useId();
  const formRef = useRef<HTMLFormElement>(null);

  // Esc and × ask before throwing typed input away; Cancel stays a plain close.
  const snapshot = JSON.stringify([
    form.name, form.description, form.satisfyAny, form.passAuth, form.editableRows, form.legacyRows, form.users,
  ]);
  const requestClose = useDiscardGuard(
    snapshot,
    onClose,
    { title: t('messages.discardConfirm'), confirmLabel: t('actions.discard') },
    form.isSubmitting,
  );

  // A rejected save puts focus on the first field it marked, not on <body>.
  const submit = async (e: FormEvent) => {
    await form.submit(e);
    requestAnimationFrame(() => {
      formRef.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
    });
  };

  return (
    <ModalShell
      isOpen
      onClose={requestClose}
      closeOnBackdrop={false}
      panelClassName="max-w-2xl"
      labelledById={titleId}
      bodyScroll
    >
      <ModalHeader
        titleId={titleId}
        title={accessList ? t('form.editTitle') : t('form.newTitle')}
        subtitle={accessList?.name}
        onClose={requestClose}
        closeLabel={t('common:buttons.close')}
      />
      <form ref={formRef} onSubmit={submit} className="flex min-h-0 flex-1 flex-col">
        <ModalBody>
          {form.formError && (
            <Notice role="alert" tone="danger">
              {form.formError}
            </Notice>
          )}

          <Section>
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label={<HelpLabel text={t('form.name')} help="help.name" />}>
                <Input
                  type="text"
                  name="name"
                  value={form.name}
                  onChange={(e) => form.setName(e.target.value)}
                  required
                  placeholder={t('form.namePlaceholder')}
                />
              </Field>
              <Field label={<HelpLabel text={t('form.description')} help="help.description" />}>
                <Input
                  type="text"
                  name="description"
                  value={form.description}
                  onChange={(e) => form.setDescription(e.target.value)}
                  placeholder={t('form.descriptionPlaceholder')}
                />
              </Field>
            </div>
            <div className="flex flex-col gap-3">
              <Checkbox
                checked={form.satisfyAny}
                onChange={(e) => form.setSatisfyAny(e.target.checked)}
                label={<HelpLabel text={t('form.satisfyAny')} help="help.satisfyAny" />}
              />
              <Checkbox
                checked={form.passAuth}
                onChange={(e) => form.setPassAuth(e.target.checked)}
                label={<HelpLabel text={t('form.passAuth')} help="help.passAuth" />}
              />
            </div>
          </Section>

          {bypass && form.satisfyAny && <DnsLoginBypassWarning count={bypass.count} hosts={bypass.hosts} />}

          <AccessRuleRows
            rows={form.editableRows}
            errors={form.rowErrors}
            onAdd={form.addRow}
            onChange={form.changeRow}
            onRemove={form.removeRow}
          />

          {form.blocksEveryone && (
            <Notice
              role="status"
              tone="warning"
              action={
                <Button size="sm" onClick={form.allowRest}>
                  {t('form.allowRest')}
                </Button>
              }
            >
              <p className="font-semibold">{t('form.denyOnlyTitle')}</p>
              <p className="mt-0.5 text-caption">{t('form.denyOnlyBody')}</p>
            </Notice>
          )}

          <LegacyRuleRows
            rows={form.legacyRows}
            errors={form.rowErrors}
            onMove={form.moveToDomain}
            onRemove={form.removeRow}
          />

          <AuthUserRows
            rows={form.users}
            errors={form.userErrors}
            onAdd={form.addUser}
            onChange={form.changeUser}
            onRemove={form.removeUser}
          />
        </ModalBody>
        <ModalFooter>
          <Button onClick={onClose}>{t('actions.cancel')}</Button>
          <Button type="submit" variant="primary" loading={form.isSubmitting}>
            {form.isSubmitting ? t('actions.save') : accessList ? t('common:buttons.save') : t('actions.create')}
          </Button>
        </ModalFooter>
      </form>
    </ModalShell>
  );
}
