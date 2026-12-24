import { Suspense, lazy, useCallback, useEffect, useRef } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { useLocation, useNavigate, useParams } from 'react-router-dom'
import { fetchProxyHost } from '../api/proxy-hosts'
import { ProxyHostList } from '../components/ProxyHostList'
import { announceHostAction, hostLabel } from '../components/proxy-host-list/hostActionStatus'
import type { TabType } from '../components/proxy-host/types'
import { Button, ModalFooter, ModalHeader, ModalShell, OverlaySpinner } from '../components/ui'
import type { ProxyHost } from '../types/proxy-host'

const loadForm = () => import('../components/ProxyHostForm')
const loadAdd = () => import('../components/add-host/AddHostDialog')
const ProxyHostForm = lazy(() => loadForm().then((m) => ({ default: m.ProxyHostForm })))
const AddHostDialog = lazy(() => loadAdd().then((m) => ({ default: m.AddHostDialog })))

const LIST = '/proxy-hosts'

/**
 * The host list, with what is open over it in the address:
 *   /proxy-hosts/new          adds a host
 *   /proxy-hosts/:id          the host's settings, ?tab= says which
 *   /proxy-hosts/:id/copy     adds a host like this one
 * The list's own search and filters stay in the query, so it does not change
 * behind the dialog and is as it was when the dialog closes.
 */
export default function ProxyHostsPage() {
  const { '*': rest = '' } = useParams()
  const [id = '', action = ''] = rest.split('/')
  const navigate = useNavigate()
  const location = useLocation()
  const current = useRef(location)
  useEffect(() => {
    current.current = location
  }, [location])

  // Warm, so the first click opens at once instead of flashing a loader.
  useEffect(() => {
    void loadForm()
    void loadAdd()
  }, [])

  const search = useCallback((tab?: string) => {
    const params = new URLSearchParams(current.current.search)
    params.delete('tab')
    if (tab && tab !== 'basic') params.set('tab', tab)
    return params.toString()
  }, [])
  const open = useCallback((path: string, tab?: TabType, replace = false) => {
    const over = current.current.state?.overList ?? current.current.pathname === LIST
    navigate({ pathname: `${LIST}/${path}`, search: search(tab) }, { replace, state: { overList: over } })
  }, [navigate, search])
  // Back to the list the dialog was opened over; one opened from a bookmark or
  // another page has no such entry to go back to.
  const close = useCallback(() => {
    if (current.current.state?.overList) navigate(-1)
    else navigate({ pathname: LIST, search: search() }, { replace: true })
  }, [navigate, search])

  const onEdit = useCallback((host: ProxyHost, tab?: TabType) => open(host.id, tab), [open])
  const onAdd = useCallback(() => open('new'), [open])
  const onClone = useCallback((host: ProxyHost) => open(`${host.id}/copy`), [open])
  const openSettings = useCallback((host: ProxyHost) => open(host.id, undefined, true), [open])

  return (
    <>
      <ProxyHostList onEdit={onEdit} onAdd={onAdd} onClone={onClone} />
      {id && (
        <Suspense fallback={<OverlaySpinner />}>
          {id === 'new' ? (
            <AddHostDialog onClose={close} onOpenSettings={openSettings} />
          ) : (
            <OneHost key={rest} id={id} onClose={close}>
              {(host) =>
                action === 'copy' ? (
                  <AddHostDialog source={host} onClose={close} onOpenSettings={openSettings} />
                ) : (
                  <ProxyHostForm
                    host={host}
                    tab={(new URLSearchParams(location.search).get('tab') as TabType) || 'basic'}
                    onTabChange={(tab) => open(id, tab, true)}
                    onClose={close}
                    onSaved={() => announceHostAction({ action: 'saved', name: hostLabel(host) })}
                  />
                )
              }
            </OneHost>
          )}
        </Suspense>
      )}
    </>
  )
}

/** Reads one host for a dialog, once: a refetch must not undo what is being edited. */
function OneHost({ id, onClose, children }: { id: string; onClose: () => void; children: (host: ProxyHost) => React.ReactNode }) {
  const { t } = useTranslation(['proxyHost', 'common'])
  const { data, error, refetch } = useQuery({
    queryKey: ['proxy-host', id],
    queryFn: () => fetchProxyHost(id),
    staleTime: Infinity,
    gcTime: 0,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
    retry: false,
  })
  if (data) return children(data)
  if (!error) return <OverlaySpinner />
  return (
    <ModalShell isOpen onClose={onClose} ariaLabel={t('open.failed')} panelClassName="max-w-md">
      <ModalHeader title={t('open.failed')} subtitle={t('open.failedDetail')} onClose={onClose} closeLabel={t('common:buttons.close')} />
      <ModalFooter>
        <Button onClick={() => refetch()}>{t('common:buttons.retry')}</Button>
        <Button variant="primary" onClick={onClose}>{t('common:buttons.close')}</Button>
      </ModalFooter>
    </ModalShell>
  )
}
