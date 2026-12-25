import { WAFSettings } from '../components/WAFSettings'
import { ExploitBlockRules } from '../components/ExploitBlockRules'
import { Fail2banManagement } from '../components/Fail2banManagement'
import { BannedIPList } from '../components/BannedIPList'
import { URIBlockManager } from '../components/URIBlockManager'
import { GlobalGeoManager } from '../components/GlobalGeoManager'
import { GlobalBotFilterManager } from '../components/GlobalBotFilterManager'
import { GlobalSecurityHeadersManager } from '../components/GlobalSecurityHeadersManager'
import { GlobalCloudProviderManager } from '../components/GlobalCloudProviderManager'
import { GlobalRateLimitManager } from '../components/GlobalRateLimitManager'
import { GlobalFail2banManager } from '../components/GlobalFail2banManager'
import { GlobalWAFManager } from '../components/GlobalWAFManager'
import { WAFTester } from '../components/WAFTester'
import { BlockCheckPage } from '../components/BlockCheckPage'
import { ExceptionsPage } from '../components/exceptions/ExceptionsPage'
import { ProtectionPage } from '../components/protection/ProtectionPage'
import { RecordedPage } from '../components/protection/RecordedPage'
import { AutoBanTabs, BackToListed } from '../components/shell/PageTrail'

export default function WAFPage({ subTab }: { subTab: 'protection' | 'recorded' | 'exceptions' | 'settings' | 'tester' | 'block-check' | 'banned-ips' | 'uri-blocks' | 'global-geo' | 'global-bot-filter' | 'global-security-headers' | 'global-cloud' | 'global-rate-limit' | 'global-fail2ban' | 'global-waf' | 'exploit-rules' | 'fail2ban' }) {
  // Sub-pages are listed in the sidebar (navigation.ts); this only renders the current one.
  return (
    <div className="space-y-6">
      {subTab === 'fail2ban' || subTab === 'global-fail2ban' ? <AutoBanTabs /> : <BackToListed />}
      {subTab === 'protection' && <ProtectionPage />}
      {subTab === 'recorded' && <RecordedPage />}
      {subTab === 'exceptions' && <ExceptionsPage />}
      {subTab === 'settings' && <WAFSettings />}
      {subTab === 'banned-ips' && <BannedIPList />}
      {subTab === 'uri-blocks' && <URIBlockManager />}
      {subTab === 'global-geo' && <GlobalGeoManager />}
      {subTab === 'global-bot-filter' && <GlobalBotFilterManager />}
      {subTab === 'global-security-headers' && <GlobalSecurityHeadersManager />}
      {subTab === 'global-cloud' && <GlobalCloudProviderManager />}
      {subTab === 'global-rate-limit' && <GlobalRateLimitManager />}
      {subTab === 'global-fail2ban' && <GlobalFail2banManager />}
      {subTab === 'global-waf' && <GlobalWAFManager />}
      {subTab === 'exploit-rules' && <ExploitBlockRules />}
      {subTab === 'fail2ban' && <Fail2banManagement />}
      {subTab === 'tester' && <WAFTester />}
      {subTab === 'block-check' && <BlockCheckPage />}
    </div>
  )
}
