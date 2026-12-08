import { createContext, useContext, type ReactNode } from 'react';

export interface ConfirmOptions {
  /** The question, naming the thing: "photos.example.com을 삭제할까요?" */
  title: string;
  /** What happens if they go ahead, when the title does not already say it. */
  description?: ReactNode;
  /** The action as a verb: "삭제", "갱신". Never "확인"/"OK". */
  confirmLabel: string;
  /** Defaults to the common "취소"/"Cancel". */
  cancelLabel?: string;
  /** `danger` for anything that deletes or cannot be undone. */
  tone?: 'default' | 'danger';
}

export type Confirm = (options: ConfirmOptions) => Promise<boolean>;

export const ConfirmContext = createContext<Confirm | null>(null);

/** `const confirm = useConfirm(); if (!(await confirm({ title, confirmLabel, tone: 'danger' }))) return;` */
export function useConfirm(): Confirm {
  const confirm = useContext(ConfirmContext);
  if (!confirm) throw new Error('useConfirm() needs <ConfirmProvider> above it');
  return confirm;
}
