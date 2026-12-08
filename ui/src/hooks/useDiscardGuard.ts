import { useRef } from 'react';
import { useConfirm } from '../components/ui/useConfirm';

interface DiscardLabels {
  /** The question: "저장하지 않은 변경 사항을 버리고 닫을까요?" */
  title: string;
  /** The verb on the button: "버리기". */
  confirmLabel: string;
}

/**
 * Close handler for a form dialog that asks before throwing typed input away.
 *
 * `snapshot` is any string that changes when the input does (JSON of the
 * fields); its first value is the baseline. Unchanged input closes at once.
 * Give the result to ModalShell's `onClose` and the header's × button; keep
 * Cancel as a plain close.
 *
 * Esc reaches every open dialog's document listener, so with the question
 * open one key press arrives here as a second close request. Requests are
 * ignored until the task after the answer, whichever listener ran first.
 */
export function useDiscardGuard(snapshot: string, onClose: () => void, labels: DiscardLabels, blocked = false) {
  const confirm = useConfirm();
  const baseline = useRef(snapshot);
  const asking = useRef(false);

  return async () => {
    if (blocked || asking.current) return;
    if (snapshot !== baseline.current) {
      asking.current = true;
      const discard = await confirm({ ...labels, tone: 'danger' });
      setTimeout(() => {
        asking.current = false;
      }, 0);
      if (!discard) return;
    }
    onClose();
  };
}
