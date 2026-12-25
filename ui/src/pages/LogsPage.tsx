import { LogViewer } from '../components/LogViewer'
import { SystemLogViewer } from '../components/SystemLogViewer'
import AuditLog from '../components/AuditLog'
import BotFilterLogs from '../components/BotFilterLogs'
import ExploitBlockLogs from '../components/ExploitBlockLogs'
import RawLogFiles from '../components/RawLogFiles'
import { BackToListed } from '../components/shell/PageTrail'

export default function LogsPage({ subTab }: { subTab: 'access' | 'blocked' | 'waf-events' | 'bot-filter' | 'exploit-blocks' | 'stream' | 'system' | 'audit' | 'raw-files' }) {
  // Sub-pages are listed in the sidebar (navigation.ts; "blocked" under Security); this only renders the current one.
  return (
    <div className="space-y-6">
      <BackToListed />
      {subTab === 'system' ? (
        <SystemLogViewer />
      ) : subTab === 'audit' ? (
        <AuditLog />
      ) : subTab === 'raw-files' ? (
        <RawLogFiles />
      ) : subTab === 'bot-filter' ? (
        <BotFilterLogs />
      ) : subTab === 'exploit-blocks' ? (
        <ExploitBlockLogs />
      ) : subTab === 'stream' ? (
        // Its own key: the access filters (URI, user agent, method) would
        // otherwise carry over into a list that has none of those fields.
        <LogViewer key="stream" logType="stream" />
      ) : subTab === 'blocked' ? (
        <LogViewer key="blocked" logType="access" blocked />
      ) : (
        <LogViewer logType={subTab === 'waf-events' ? 'modsec' : subTab} />
      )}
    </div>
  )
}
