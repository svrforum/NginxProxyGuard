import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useId, useState } from 'react';
import { getUpstream, updateUpstream, getUpstreamHealth } from '../api/security';
import type { CreateUpstreamRequest } from '../types/security';
import { formatDateTime } from '../utils/dateTime';
import {
  Badge,
  Button,
  Checkbox,
  Field,
  IconPlus,
  Input,
  ModalBody,
  ModalFooter,
  ModalHeader,
  ModalShell,
  Notice,
  Select,
  Spinner,
} from './ui';

interface UpstreamPanelProps {
  proxyHostId: string;
  onClose: () => void;
}

export default function UpstreamPanel({ proxyHostId, onClose }: UpstreamPanelProps) {
  const queryClient = useQueryClient();
  const titleId = useId();
  const [showAddServer, setShowAddServer] = useState(false);

  const { data: upstream, isLoading } = useQuery({
    queryKey: ['upstream', proxyHostId],
    queryFn: () => getUpstream(proxyHostId),
  });

  const { data: health } = useQuery({
    queryKey: ['upstream-health', upstream?.id],
    queryFn: () => getUpstreamHealth(upstream!.id),
    enabled: !!upstream?.id && upstream?.health_check_enabled,
    refetchInterval: 60000, // Refresh every 30 seconds
  });

  const mutation = useMutation({
    mutationFn: (data: CreateUpstreamRequest) => updateUpstream(proxyHostId, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['upstream', proxyHostId] });
    },
  });

  const [form, setForm] = useState<CreateUpstreamRequest>({
    name: '',
    load_balance: 'round_robin',
    health_check_enabled: false,
    health_check_interval: 30,
    health_check_timeout: 5,
    health_check_path: '/',
    health_check_expected_status: 200,
    keepalive: 32,
    servers: [],
  });

  const [newServer, setNewServer] = useState({
    address: '',
    port: 80,
    weight: 1,
    max_fails: 3,
    fail_timeout: 30,
    is_backup: false,
  });

  // Sync form with upstream data
  if (upstream && form.name === '' && upstream.name) {
    setForm({
      name: upstream.name,
      load_balance: upstream.load_balance,
      health_check_enabled: upstream.health_check_enabled,
      health_check_interval: upstream.health_check_interval,
      health_check_timeout: upstream.health_check_timeout,
      health_check_path: upstream.health_check_path,
      health_check_expected_status: upstream.health_check_expected_status,
      keepalive: upstream.keepalive,
      servers: upstream.servers?.map((s) => ({
        address: s.address,
        port: s.port,
        weight: s.weight,
        max_fails: s.max_fails,
        fail_timeout: s.fail_timeout,
        is_backup: s.is_backup,
        is_down: s.is_down,
      })) || [],
    });
  }

  const handleAddServer = () => {
    if (!newServer.address) return;
    setForm({
      ...form,
      servers: [...(form.servers || []), newServer],
    });
    setNewServer({
      address: '',
      port: 80,
      weight: 1,
      max_fails: 3,
      fail_timeout: 30,
      is_backup: false,
    });
    setShowAddServer(false);
  };

  const handleRemoveServer = (index: number) => {
    setForm({
      ...form,
      servers: form.servers?.filter((_, i) => i !== index),
    });
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    mutation.mutate(form);
  };

  // Never mounted by the app at the moment (nothing imports it); kept on the
  // shared components so it matches when it is wired up again.
  if (isLoading) {
    return (
      <ModalShell isOpen onClose={onClose} ariaLabel="Upstream / Load Balancing" panelClassName="max-w-xs">
        <div role="status" className="flex items-center justify-center gap-3 p-8 text-fg">
          <Spinner size={20} className="text-accent" />
          Loading...
        </div>
      </ModalShell>
    );
  }

  return (
    <ModalShell isOpen onClose={onClose} closeOnBackdrop={false} labelledById={titleId} panelClassName="max-w-3xl" bodyScroll>
      <ModalHeader titleId={titleId} title="Upstream / Load Balancing" onClose={onClose} closeLabel="Close" />

      <form onSubmit={handleSubmit} className="flex min-h-0 flex-1 flex-col">
        <ModalBody variant="surface">
          {/* Health Status */}
          {health && (
            <Notice tone={health.is_healthy ? 'success' : 'danger'}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-semibold">{health.is_healthy ? 'Healthy' : 'Unhealthy'}</span>
                <span className="tabular-nums">
                  {health.healthy_count} / {health.healthy_count + health.unhealthy_count} servers up
                </span>
              </div>
              {health.last_check_at && <p className="mt-1 text-caption">Last check: {formatDateTime(health.last_check_at)}</p>}
            </Notice>
          )}

          {/* Basic Settings */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <Field label="Name">
              <Input
                value={form.name || ''}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
                placeholder="upstream_backend"
              />
            </Field>
            <Field label="Load Balance">
              <Select value={form.load_balance} onChange={(e) => setForm({ ...form, load_balance: e.target.value })}>
                <option value="round_robin">Round Robin</option>
                <option value="least_conn">Least Connections</option>
                <option value="ip_hash">IP Hash</option>
                <option value="random">Random</option>
              </Select>
            </Field>
          </div>

          <Field label="Keepalive Connections">
            <Input
              type="number"
              value={form.keepalive || 32}
              onChange={(e) => setForm({ ...form, keepalive: parseInt(e.target.value) })}
              min={0}
            />
          </Field>

          {/* Health Check Settings */}
          <div className="flex flex-col gap-3 border-t border-subtle pt-4">
            <Checkbox
              label={<span className="font-semibold">Enable Health Check</span>}
              checked={form.health_check_enabled || false}
              onChange={(e) => setForm({ ...form, health_check_enabled: e.target.checked })}
            />

            {form.health_check_enabled && (
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <Field label="Interval (sec)">
                  <Input
                    type="number"
                    value={form.health_check_interval || 30}
                    onChange={(e) => setForm({ ...form, health_check_interval: parseInt(e.target.value) })}
                    min={5}
                  />
                </Field>
                <Field label="Timeout (sec)">
                  <Input
                    type="number"
                    value={form.health_check_timeout || 5}
                    onChange={(e) => setForm({ ...form, health_check_timeout: parseInt(e.target.value) })}
                    min={1}
                  />
                </Field>
                <Field label="Health Check Path">
                  <Input
                    value={form.health_check_path || '/'}
                    onChange={(e) => setForm({ ...form, health_check_path: e.target.value })}
                    placeholder="/health"
                  />
                </Field>
                <Field label="Expected Status">
                  <Input
                    type="number"
                    value={form.health_check_expected_status || 200}
                    onChange={(e) => setForm({ ...form, health_check_expected_status: parseInt(e.target.value) })}
                  />
                </Field>
              </div>
            )}
          </div>

          {/* Servers */}
          <div className="flex flex-col gap-2 border-t border-subtle pt-4">
            <div className="flex items-center justify-between gap-3">
              <h3 className="text-base font-bold text-fg">Backend Servers</h3>
              <Button size="sm" variant="ghost" leadingIcon={<IconPlus />} onClick={() => setShowAddServer(true)}>
                Add Server
              </Button>
            </div>

            {showAddServer && (
              <div className="flex flex-col gap-3 rounded-section bg-well p-3">
                <div className="grid grid-cols-4 gap-2">
                  <Input
                    className="col-span-4 sm:col-span-2"
                    aria-label="Address"
                    value={newServer.address}
                    onChange={(e) => setNewServer({ ...newServer, address: e.target.value })}
                    placeholder="192.0.2.10 or hostname"
                  />
                  <Input
                    className="col-span-2 sm:col-span-1"
                    type="number"
                    aria-label="Port"
                    value={newServer.port}
                    onChange={(e) => setNewServer({ ...newServer, port: parseInt(e.target.value) })}
                    placeholder="Port"
                  />
                  <Input
                    className="col-span-2 sm:col-span-1"
                    type="number"
                    aria-label="Weight"
                    value={newServer.weight}
                    onChange={(e) => setNewServer({ ...newServer, weight: parseInt(e.target.value) })}
                    placeholder="Weight"
                  />
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <Checkbox
                    label="Backup server"
                    checked={newServer.is_backup}
                    onChange={(e) => setNewServer({ ...newServer, is_backup: e.target.checked })}
                  />
                  <div className="flex gap-2">
                    <Button size="sm" onClick={() => setShowAddServer(false)}>
                      Cancel
                    </Button>
                    <Button size="sm" variant="primary" onClick={handleAddServer}>
                      Add
                    </Button>
                  </div>
                </div>
              </div>
            )}

            {(form.servers || []).length === 0 ? (
              <p className="p-4 text-center text-sm text-fg-subtle">No servers configured</p>
            ) : (
              <ul className="flex flex-col divide-y divide-subtle">
                {form.servers?.map((server, index) => {
                  const healthStatus = health?.servers?.find(
                    (s) => s.address === server.address && s.port === server.port
                  );
                  return (
                    <li key={index} className="flex items-center justify-between gap-3 py-2.5">
                      <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
                        {healthStatus && (
                          <span
                            role="img"
                            aria-label={healthStatus.is_healthy ? 'Healthy' : 'Unhealthy'}
                            className={`size-2 rounded-full ${healthStatus.is_healthy ? 'bg-success' : 'bg-danger'}`}
                          />
                        )}
                        <span className="font-mono text-sm break-all text-fg">
                          {server.address}:{server.port}
                        </span>
                        <span className="text-caption text-fg-subtle tabular-nums">weight: {server.weight}</span>
                        {server.is_backup && <Badge tone="warning">backup</Badge>}
                        {server.is_down && <Badge tone="danger">down</Badge>}
                      </div>
                      <Button size="sm" variant="danger" onClick={() => handleRemoveServer(index)}>
                        Remove
                      </Button>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        </ModalBody>

        <ModalFooter>
          <Button onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" loading={mutation.isPending}>
            {mutation.isPending ? 'Saving...' : 'Save'}
          </Button>
        </ModalFooter>
      </form>
    </ModalShell>
  );
}
