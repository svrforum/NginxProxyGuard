// Carries "the host form saved this host" to the host list. The form is a
// dialog opened over the list, so the list is mounted when the save finishes;
// an event nobody listens to is dropped (nothing is replayed later).

export type HostAction = 'created' | 'saved' | 'cloned' | 'enabled' | 'disabled' | 'deleted';

export interface HostActionEvent {
  action: HostAction;
  /** How the row names the host: its first domain, or a stream host's listener. */
  name: string;
  /** Set for a new host, so the list can bring its row into view. */
  hostId?: string;
}

type Listener = (event: HostActionEvent) => void;
const listeners = new Set<Listener>();

export function announceHostAction(event: HostActionEvent): void {
  listeners.forEach((listener) => listener(event));
}

/** Returns the unsubscribe function, so it can be an effect's cleanup. */
export function onHostAction(listener: Listener): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

/** The name a row shows for a host (also used in messages about it). */
export function hostLabel(host: {
  proxy_type?: string;
  domain_names?: string[];
  stream_protocol?: string;
  stream_listen_host?: string;
  stream_listen_port?: number;
}): string {
  if (host.proxy_type === 'stream') {
    const protocol = (host.stream_protocol || 'tcp').toUpperCase();
    return `${protocol} ${host.stream_listen_host?.trim() || '*'}:${host.stream_listen_port || '?'}`;
  }
  return host.domain_names?.find((d) => d.trim()) ?? '';
}
