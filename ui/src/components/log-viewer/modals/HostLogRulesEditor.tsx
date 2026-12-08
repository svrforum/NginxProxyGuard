import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import type { HostLogRules } from '../../../types/log';
import { Button, Checkbox, Field, Input, Textarea } from '../../ui';

interface HostLogRulesEditorProps {
  rules: HostLogRules;
  saving: boolean;
  /** Why the last save was refused; shown above the buttons. */
  error: string | null;
  onSave: (rules: HostLogRules) => void;
  onCancel: () => void;
  /** A stream host (#392): its sessions have no method or path, so only those fields stay. */
  stream?: boolean;
}

/** Entries separated by commas, spaces or lines. */
const splitWords = (value: string) => value.split(/[\s,]+/).filter(Boolean);
/** One path per line: a path may hold a comma or a space. */
const splitLines = (value: string) => value.split('\n').map((s) => s.trim()).filter(Boolean);

/** The form for one host's log rules (#347). The server checks the entries. */
export function HostLogRulesEditor({ rules, saving, error, onSave, onCancel, stream = false }: HostLogRulesEditorProps) {
  const { t } = useTranslation('logs');
  const [skipAll, setSkipAll] = useState(rules.skip_all);
  const [statuses, setStatuses] = useState(rules.skip_statuses.join(', '));
  const [methods, setMethods] = useState(rules.skip_methods.join(', '));
  const [paths, setPaths] = useState(rules.skip_paths.join('\n'));

  const save = () =>
    onSave({
      skip_all: skipAll,
      skip_statuses: splitWords(statuses),
      skip_methods: splitWords(methods),
      skip_paths: splitLines(paths),
    });

  return (
    <div className="mt-3 flex flex-col gap-3 rounded-section bg-well p-4">
      <Checkbox
        checked={skipAll}
        onChange={(e) => setSkipAll(e.target.checked)}
        label={t(stream ? 'collectionRules.skipAllLabelStream' : 'collectionRules.skipAllLabel')}
      />
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <Field
          label={t('collectionRules.statuses')}
          hint={t(stream ? 'collectionRules.streamStatusesHelp' : 'collectionRules.statusesHelp')}
        >
          <Input
            value={statuses}
            onChange={(e) => setStatuses(e.target.value)}
            disabled={skipAll}
            placeholder="207, 3xx"
            className="font-mono"
          />
        </Field>
        {!stream && (
          <Field label={t('collectionRules.methods')} hint={t('collectionRules.methodsHelp')}>
            <Input
              value={methods}
              onChange={(e) => setMethods(e.target.value)}
              disabled={skipAll}
              placeholder="PROPFIND, OPTIONS"
              className="font-mono"
            />
          </Field>
        )}
      </div>
      {!stream && (
        <Field label={t('collectionRules.paths')} hint={t('collectionRules.pathsHelp')}>
          <Textarea
            value={paths}
            onChange={(e) => setPaths(e.target.value)}
            disabled={skipAll}
            rows={3}
            placeholder="/remote.php/dav/"
            className="font-mono"
          />
        </Field>
      )}
      {error && (
        <p role="alert" className="text-sm text-danger">
          {error}
        </p>
      )}
      <div className="flex justify-end gap-2">
        <Button onClick={onCancel} disabled={saving}>
          {t('collectionRules.cancel')}
        </Button>
        <Button variant="primary" onClick={save} loading={saving}>
          {t('collectionRules.save')}
        </Button>
      </div>
    </div>
  );
}
