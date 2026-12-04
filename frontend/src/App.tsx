import React, { useState, useEffect, useCallback } from 'react';
import { Header } from './components/Header';
import { HealthGaugeCard } from './components/HealthGaugeCard';
import { ThreatMap } from './components/ThreatMap';
import { HeartbeatGrid } from './components/HeartbeatGrid';
import { ObservabilityMatrix } from './components/ObservabilityMatrix';
import { IncidentFeed } from './components/IncidentFeed';
import { QueryLatencyAnalyzer } from './components/QueryLatencyAnalyzer';
import { RemediationAdvisor } from './components/RemediationAdvisor';
import { ReportExporter } from './components/ReportExporter';
import { AttackSimulator } from './components/AttackSimulator';
import { BrowserPhishingDefense } from './components/BrowserPhishingDefense';
import { ZeroTrustDeceptionSuite } from './components/ZeroTrustDeceptionSuite';
import { FileUploadMalwareGuard } from './components/FileUploadMalwareGuard';
import { TrafficMonitor } from './components/TrafficMonitor';
import { SurfaceScanner } from './components/SurfaceScanner';
import { ZeekNetworkMonitor } from './components/ZeekNetworkMonitor';
import { LandingHome } from './components/LandingHome';
import { LoginModal } from './components/LoginModal';
import { AccountSecurityModal } from './components/AccountSecurityModal';
import { UserManagement } from './components/UserManagement';
import { ConnectionPanel } from './components/ConnectionPanel';
import { SocCommandCenter } from './components/SocCommandCenter';
import { RealtimeThreatAlertPrompt, LiveThreatAlert } from './components/RealtimeThreatAlertPrompt';
import { api, authStorage } from './services/api';
import {
  SystemOverview,
  ThreatIncident,
  SyntheticProbe,
  ThreatMapNode,
  QueryMetricsResponse,
  AdvisorResponse,
  AuthSessionUser,
} from './types/dashboard';
import { Globe, Activity, Sparkles, FileText, Flame, Users, ShieldCheck, ShieldAlert, Radar, Network, Bug, Crosshair, FileCheck2 } from 'lucide-react';

export const App: React.FC = () => {
  const [selectedSystem, setSelectedSystem] = useState<string>('');
  const [currentView, setCurrentView] = useState<'home' | 'dashboard' | 'users'>(() => {
    try {
      const params = new URLSearchParams(window.location.search);
      if (params.get('soc_alarm') === '1') return 'dashboard';
    } catch {}
    return 'home';
  });
  const [activeSocTab, setActiveSocTab] = useState<'soc' | 'threats' | 'observability' | 'advisor' | 'reports' | 'simulator' | 'beef-set' | 'zero-trust-deception' | 'upload-scanner' | 'traffic' | 'scanner' | 'zeek' | 'connect'>('soc');
  
  // Auth state
  const [currentUser, setCurrentUser] = useState<AuthSessionUser | null>(authStorage.getUser());
  const [isLoginModalOpen, setIsLoginModalOpen] = useState<boolean>(false);
  const [isSecurityModalOpen, setIsSecurityModalOpen] = useState<boolean>(false);

  // Telemetry data states
  const [overview, setOverview] = useState<SystemOverview | null>(null);
  const [threatNodes, setThreatNodes] = useState<ThreatMapNode[]>([]);
  const [probes, setProbes] = useState<SyntheticProbe[]>([]);
  const [incidents, setIncidents] = useState<ThreatIncident[]>([]);
  const [queryMetrics, setQueryMetrics] = useState<QueryMetricsResponse | null>(null);
  const [advisorData, setAdvisorData] = useState<AdvisorResponse | null>(null);
  
  // UI states
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);
  const [autoRefreshInterval, setAutoRefreshInterval] = useState<number>(5000);

  // 3-Minute Session Inactivity Timeout (180 seconds)
  const INACTIVITY_TIMEOUT_SECONDS = 180;
  const [sessionTimeRemaining, setSessionTimeRemaining] = useState<number>(INACTIVITY_TIMEOUT_SECONDS);
  const [sessionTimeoutNotice, setSessionTimeoutNotice] = useState<boolean>(false);

  // Validate active auth session on mount
  useEffect(() => {
    const verifySession = async () => {
      if (authStorage.getToken()) {
        const res = await api.getMe();
        if (res.sessionValid && res.user) {
          const cleanUser = {
            ...res.user,
            fullName: res.user.fullName?.replace(/\s*\(Super Admin\)/i, '').trim() || 'Abdulgaffar Bello',
          };
          setCurrentUser(cleanUser);
          authStorage.setUser(cleanUser);
        } else {
          setCurrentUser(null);
        }
      }
    };
    verifySession();
  }, []);

  // Inactivity tracking: resets on any user interaction (mousemove, keydown, click, scroll, touchstart)
  useEffect(() => {
    if (!currentUser) {
      setSessionTimeRemaining(INACTIVITY_TIMEOUT_SECONDS);
      return;
    }

    let lastActivityTime = Date.now();

    const handleUserActivity = () => {
      lastActivityTime = Date.now();
      setSessionTimeRemaining(INACTIVITY_TIMEOUT_SECONDS);
    };

    const activityEvents = ['mousemove', 'keydown', 'mousedown', 'touchstart', 'scroll'];
    activityEvents.forEach((ev) => window.addEventListener(ev, handleUserActivity, { passive: true }));

    // Tick every 1 second
    const interval = setInterval(() => {
      const elapsedSeconds = Math.floor((Date.now() - lastActivityTime) / 1000);
      const remaining = Math.max(0, INACTIVITY_TIMEOUT_SECONDS - elapsedSeconds);
      setSessionTimeRemaining(remaining);

      if (remaining === 0) {
        // Automatically terminate session due to 3-minute inactivity
        clearInterval(interval);
        api.logout().catch(() => {});
        setCurrentUser(null);
        setCurrentView('home');
        setSessionTimeoutNotice(true);
      }
    }, 1000);

    return () => {
      activityEvents.forEach((ev) => window.removeEventListener(ev, handleUserActivity));
      clearInterval(interval);
    };
  }, [currentUser]);

  // Real-time Click Monitoring & Recording for every interactive action across all users
  useEffect(() => {
    let lastTracked = 0;
    let lastTargetText = '';

    const handleGlobalClick = (event: MouseEvent) => {
      const target = event.target as HTMLElement | null;
      if (!target) return;

      // Identify interactive elements (buttons, links, menu items, tabs, inputs)
      const interactiveEl = target.closest('button, a, [role="button"], input[type="submit"], select, [data-track]');
      if (!interactiveEl) return;

      const rawText = (
        interactiveEl.getAttribute('data-track') ||
        interactiveEl.getAttribute('aria-label') ||
        interactiveEl.getAttribute('title') ||
        interactiveEl.textContent?.trim().slice(0, 80) ||
        interactiveEl.tagName.toLowerCase()
      ).replace(/\s+/g, ' ');

      const now = Date.now();
      // Throttle identical rapid clicks within 800ms
      if (now - lastTracked < 800 && lastTargetText === rawText) {
        return;
      }

      lastTracked = now;
      lastTargetText = rawText;

      const tagName = interactiveEl.tagName.toLowerCase();
      const details = `Clicked <${tagName}> "${rawText}"`;

      api.trackUserAction({
        action: 'CLICK',
        systemId: 'THE-WATCH-SOC',
        details,
        target: rawText,
      });
    };

    window.addEventListener('click', handleGlobalClick, { capture: true, passive: true });
    return () => {
      window.removeEventListener('click', handleGlobalClick, { capture: true });
    };
  }, [currentUser]);

  const fetchData = useCallback(async () => {
    if (currentView === 'home' || !currentUser || !authStorage.getToken()) return; // Require authenticated session
    setIsRefreshing(true);
    try {
      const [
        overviewRes,
        threatMapRes,
        probesRes,
        incidentsRes,
        queriesRes,
        advisorRes,
      ] = await Promise.all([
        api.getOverview(selectedSystem || undefined),
        api.getThreatMap(selectedSystem || undefined),
        api.getProbes(selectedSystem || undefined),
        api.getIncidents({ systemId: selectedSystem || undefined, limit: 250 }),
        api.getQueryMetrics(selectedSystem || undefined, false),
        api.getAdvisorRecommendations(selectedSystem || undefined),
      ]);

      setOverview(overviewRes);
      setThreatNodes(threatMapRes.nodes || []);
      setProbes(probesRes || []);
      setIncidents(incidentsRes || []);
      setQueryMetrics(queriesRes);
      setAdvisorData(advisorRes);
    } catch (err) {
      console.error('[Dashboard] Error fetching telemetry data:', err);
    } finally {
      setIsRefreshing(false);
    }
  }, [selectedSystem, currentView, currentUser]);

  useEffect(() => {
    if (currentView !== 'home' && currentUser) {
      fetchData();
    }

    if (autoRefreshInterval > 0 && currentView !== 'home' && currentUser) {
      const timer = setInterval(fetchData, autoRefreshInterval);
      return () => clearInterval(timer);
    }
  }, [fetchData, autoRefreshInterval, currentView, currentUser]);

  const handleUpdateIncidentStatus = async (id: string, status: 'ACKNOWLEDGED' | 'RESOLVED') => {
    // 1. Immediate optimistic UI update
    setIncidents((prev) =>
      prev.map((inc) => (inc.id === id ? { ...inc, status } : inc))
    );
    setOverview((prev) => {
      if (!prev) return prev;
      return {
        ...prev,
        unresolvedIncidents: Math.max(0, prev.unresolvedIncidents - (status === 'RESOLVED' ? 1 : 0)),
      };
    });

    try {
      await api.updateIncidentStatus(id, status);
    } catch (err) {
      console.error('[Incident] Failed to update status on server:', err);
    }

    await fetchData();
  };

  const handleRunProbe = async (id: string) => {
    await api.runProbe(id);
    await fetchData();
  };

  const handleLoginSuccess = (user: AuthSessionUser) => {
    const cleanUser = {
      ...user,
      fullName: user.fullName?.replace(/\s*\(Super Admin\)/i, '').trim() || 'Abdulgaffar Bello',
    };
    setCurrentUser(cleanUser);
    authStorage.setUser(cleanUser);
    // If super admin, stay ready or navigate to SOC
    if (currentView === 'home') {
      setCurrentView('dashboard');
    }
  };

  const handleLogout = async () => {
    await api.logout();
    setCurrentUser(null);
    setCurrentView('home');
  };

  const handleTabChangeFromHeader = (tab: string) => {
    if (tab === 'home') {
      setCurrentView('home');
    } else if (tab === 'users') {
      setCurrentView('users');
    } else {
      setCurrentView('dashboard');
    }
  };

  const handleViewThreatInWarRoom = useCallback((_alert: LiveThreatAlert) => {
    setCurrentView('dashboard');
    setActiveSocTab('soc');
    try {
      window.focus();
      window.scrollTo({ top: 0, behavior: 'smooth' });
    } catch {}
    fetchData();
  }, [fetchData]);

  // Automatically bring the user onto The Watch SOC screen if they are on the Home screen or another browser tab,
  // WITHOUT kicking them out of whichever SOC page/tab they are currently working on.
  const handleAutoNavigateOnAlarm = useCallback((_alert: LiveThreatAlert) => {
    setCurrentView((prevView) => (prevView === 'home' ? 'dashboard' : prevView));
    try {
      window.focus();
    } catch {}
  }, []);

  return (
    <>
      {currentView === 'home' || !currentUser ? (
        <LandingHome
          currentUser={currentUser}
          onOpenLogin={() => setIsLoginModalOpen(true)}
          onEnterDashboard={() => {
            if (!currentUser) {
              setIsLoginModalOpen(true);
            } else {
              setCurrentView('dashboard');
            }
          }}
          onOpenUserManagement={() => {
            if (!currentUser) {
              setIsLoginModalOpen(true);
            } else {
              setCurrentView('users');
            }
          }}
        />
      ) : (
        <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col font-sans selection:bg-cyan-500 selection:text-black">
          
          {/* 1. Header Bar with Auth, Navigation & WAT Clock */}
          <Header
            overview={overview}
            selectedSystem={selectedSystem}
            onSelectSystem={setSelectedSystem}
            onRefresh={fetchData}
            isRefreshing={isRefreshing}
            autoRefreshInterval={autoRefreshInterval}
            setAutoRefreshInterval={setAutoRefreshInterval}
            currentUser={currentUser}
            activeTab={currentView === 'users' ? 'users' : 'overview'}
            onTabChange={handleTabChangeFromHeader}
            onOpenLogin={() => setIsLoginModalOpen(true)}
            onOpenAccountSecurity={() => setIsSecurityModalOpen(true)}
            onLogout={handleLogout}
            onGoHome={() => setCurrentView('home')}
            sessionTimeRemaining={sessionTimeRemaining}
          />

      {/* Main Content Area */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 py-6 space-y-6">
        
        {/* VIEW 1: SUPER ADMIN USER MANAGEMENT CONSOLE */}
        {currentView === 'users' && currentUser?.role === 'SUPER_ADMIN' && (
          <UserManagement currentUser={currentUser} />
        )}

        {/* VIEW 2: SOC TELEMETRY & COMMAND CENTER */}
        {currentView === 'dashboard' && (
          <>
            {/* Platform Reliability Gauges */}
            <HealthGaugeCard overview={overview} />

            {/* Sub-Navigation Tabs (SOC Neutral & Primary Action Hierarchy) */}
            <div className="flex overflow-x-auto whitespace-nowrap scrollbar-hide items-center justify-between gap-3 border-b border-slate-700 pb-3" style={{ scrollbarWidth: 'none', msOverflowStyle: 'none' }}>
              <div className="flex items-center gap-1.5 bg-slate-900 p-1.5 rounded-xl border border-slate-700 shrink-0">
                
                <button
                  onClick={() => setActiveSocTab('soc')}
                  className={`flex items-center gap-2 px-3.5 py-1.5 rounded-lg text-xs font-bold transition border ${
                    activeSocTab === 'soc'
                      ? 'bg-blue-600 hover:bg-blue-500 text-white border-blue-500/40 shadow-sm'
                      : 'bg-slate-800 hover:bg-slate-700 text-slate-100 border-slate-700'
                  }`}
                >
                  <ShieldAlert className="w-3.5 h-3.5 text-red-400" />
                  <span>SOC War Room & Ops</span>
                  <span className="bg-red-500/10 text-red-400 border border-red-500/30 text-[10px] font-mono px-1.5 py-0.2 rounded">
                    LIVE
                  </span>
                </button>

                <button
                  onClick={() => setActiveSocTab('threats')}
                  className={`flex items-center gap-2 px-3.5 py-1.5 rounded-lg text-xs font-bold transition border ${
                    activeSocTab === 'threats'
                      ? 'bg-blue-600 hover:bg-blue-500 text-white border-blue-500/40 shadow-sm'
                      : 'bg-slate-800 hover:bg-slate-700 text-slate-100 border-slate-700'
                  }`}
                >
                  <Globe className="w-3.5 h-3.5" />
                  <span>Threat Radar & Incidents</span>
                  {(overview?.unresolvedIncidents || 0) > 0 && (
                    <span className="bg-red-500/10 text-red-400 border border-red-500/30 text-[10px] font-mono px-1.5 py-0.2 rounded">
                      {overview?.unresolvedIncidents}
                    </span>
                  )}
                </button>

                <button
                  onClick={() => setActiveSocTab('observability')}
                  className={`flex items-center gap-2 px-3.5 py-1.5 rounded-lg text-xs font-bold transition border ${
                    activeSocTab === 'observability'
                      ? 'bg-blue-600 hover:bg-blue-500 text-white border-blue-500/40 shadow-sm'
                      : 'bg-slate-800 hover:bg-slate-700 text-slate-100 border-slate-700'
                  }`}
                >
                  <Activity className="w-3.5 h-3.5" />
                  <span>7-Level Observability &amp; Probes</span>
                </button>

                <button
                  onClick={() => setActiveSocTab('advisor')}
                  className={`flex items-center gap-2 px-3.5 py-1.5 rounded-lg text-xs font-bold transition border ${
                    activeSocTab === 'advisor'
                      ? 'bg-blue-600 hover:bg-blue-500 text-white border-blue-500/40 shadow-sm'
                      : 'bg-slate-800 hover:bg-slate-700 text-slate-100 border-slate-700'
                  }`}
                >
                  <Sparkles className="w-3.5 h-3.5" />
                  <span>Self-Healing Advisor</span>
                </button>

                <button
                  onClick={() => setActiveSocTab('reports')}
                  className={`flex items-center gap-2 px-3.5 py-1.5 rounded-lg text-xs font-bold transition border ${
                    activeSocTab === 'reports'
                      ? 'bg-blue-600 hover:bg-blue-500 text-white border-blue-500/40 shadow-sm'
                      : 'bg-slate-800 hover:bg-slate-700 text-slate-100 border-slate-700'
                  }`}
                >
                  <FileText className="w-3.5 h-3.5" />
                  <span>Forensic Reports (PDF/CSV)</span>
                </button>

                <button
                  onClick={() => setActiveSocTab('simulator')}
                  className={`flex items-center gap-2 px-3.5 py-1.5 rounded-lg text-xs font-bold transition border ${
                    activeSocTab === 'simulator'
                      ? 'bg-blue-600 hover:bg-blue-500 text-white border-blue-500/40 shadow-sm'
                      : 'bg-slate-800 hover:bg-slate-700 text-slate-100 border-slate-700'
                  }`}
                >
                  <Flame className="w-3.5 h-3.5" />
                  <span>Attack Simulator</span>
                </button>

                <button
                  onClick={() => setActiveSocTab('beef-set')}
                  className={`flex items-center gap-2 px-3.5 py-1.5 rounded-lg text-xs font-bold transition border ${
                    activeSocTab === 'beef-set'
                      ? 'bg-blue-600 hover:bg-blue-500 text-white border-blue-500/40 shadow-sm'
                      : 'bg-slate-800 hover:bg-slate-700 text-slate-100 border-slate-700'
                  }`}
                >
                  <Bug className="w-3.5 h-3.5 text-red-400" />
                  <span>BeEF &amp; SET Defense</span>
                </button>

                <button
                  onClick={() => setActiveSocTab('zero-trust-deception')}
                  className={`flex items-center gap-2 px-3.5 py-1.5 rounded-lg text-xs font-bold transition border ${
                    activeSocTab === 'zero-trust-deception'
                      ? 'bg-blue-600 hover:bg-blue-500 text-white border-blue-500/40 shadow-sm'
                      : 'bg-slate-800 hover:bg-slate-700 text-slate-100 border-slate-700'
                  }`}
                >
                  <Crosshair className="w-3.5 h-3.5 text-emerald-400" />
                  <span>Honeypot, Zero-Trust &amp; DLP</span>
                </button>

                <button
                  onClick={() => setActiveSocTab('upload-scanner')}
                  className={`flex items-center gap-2 px-3.5 py-1.5 rounded-lg text-xs font-bold transition border ${
                    activeSocTab === 'upload-scanner'
                      ? 'bg-blue-600 hover:bg-blue-500 text-white border-blue-500/40 shadow-sm'
                      : 'bg-slate-800 hover:bg-slate-700 text-slate-100 border-slate-700'
                  }`}
                >
                  <FileCheck2 className="w-3.5 h-3.5 text-amber-400" />
                  <span>Upload Malware Guard</span>
                </button>

                <button
                  onClick={() => setActiveSocTab('traffic')}
                  className={`flex items-center gap-2 px-3.5 py-1.5 rounded-lg text-xs font-bold transition border ${
                    activeSocTab === 'traffic'
                      ? 'bg-blue-600 hover:bg-blue-500 text-white border-blue-500/40 shadow-sm'
                      : 'bg-slate-800 hover:bg-slate-700 text-slate-100 border-slate-700'
                  }`}
                >
                  <Activity className="w-3.5 h-3.5" />
                  <span>Wireshark Traffic</span>
                </button>

                <button
                  onClick={() => setActiveSocTab('scanner')}
                  className={`flex items-center gap-2 px-3.5 py-1.5 rounded-lg text-xs font-bold transition border ${
                    activeSocTab === 'scanner'
                      ? 'bg-blue-600 hover:bg-blue-500 text-white border-blue-500/40 shadow-sm'
                      : 'bg-slate-800 hover:bg-slate-700 text-slate-100 border-slate-700'
                  }`}
                >
                  <Radar className="w-3.5 h-3.5" />
                  <span>Nmap &amp; Vuln Scanner</span>
                </button>

                <button
                  onClick={() => setActiveSocTab('zeek')}
                  className={`flex items-center gap-2 px-3.5 py-1.5 rounded-lg text-xs font-bold transition border ${
                    activeSocTab === 'zeek'
                      ? 'bg-blue-600 hover:bg-blue-500 text-white border-blue-500/40 shadow-sm'
                      : 'bg-slate-800 hover:bg-slate-700 text-slate-100 border-slate-700'
                  }`}
                >
                  <Network className="w-3.5 h-3.5" />
                  <span>Zeek NSM</span>
                </button>

                <button
                  onClick={() => setActiveSocTab('connect')}
                  className={`flex items-center gap-2 px-3.5 py-1.5 rounded-lg text-xs font-bold transition border ${
                    activeSocTab === 'connect'
                      ? 'bg-blue-600 hover:bg-blue-500 text-white border-blue-500/40 shadow-sm'
                      : 'bg-slate-800 hover:bg-slate-700 text-slate-100 border-slate-700'
                  }`}
                >
                  <Globe className="w-3.5 h-3.5" />
                  <span>Connect Systems</span>
                </button>

              </div>

              <span className="text-xs text-slate-500 font-mono hidden md:inline">
                Timezone: West Africa Time (WAT / UTC+1)
              </span>
            </div>

            {/* Tab Content Panes */}
            {activeSocTab === 'soc' && (
              <div className="space-y-6">
                <SocCommandCenter
                  currentUser={currentUser}
                  selectedSystem={selectedSystem}
                />
              </div>
            )}

            {activeSocTab === 'threats' && (
              <div className="space-y-6">
                <ThreatMap nodes={threatNodes} />
                <IncidentFeed
                  incidents={incidents}
                  onUpdateStatus={handleUpdateIncidentStatus}
                />
              </div>
            )}

            {activeSocTab === 'observability' && (
              <div className="space-y-6">
                <ObservabilityMatrix
                  overview={overview}
                  probes={probes}
                  incidents={incidents}
                  queryMetrics={queryMetrics}
                  advisorData={advisorData}
                  onSelectTab={(tab) => setActiveSocTab(tab)}
                />
                <HeartbeatGrid probes={probes} onRunProbe={handleRunProbe} />
                <QueryLatencyAnalyzer data={queryMetrics} />
              </div>
            )}

            {activeSocTab === 'advisor' && (
              <div className="space-y-6">
                <RemediationAdvisor advisorData={advisorData} />
              </div>
            )}

            {activeSocTab === 'reports' && (
              <div className="space-y-6">
                <ReportExporter selectedSystem={selectedSystem} />
              </div>
            )}

            {activeSocTab === 'simulator' && (
              <div className="space-y-6">
                <AttackSimulator
                  selectedSystem={selectedSystem}
                  onSimulationTriggered={fetchData}
                />
              </div>
            )}

            {activeSocTab === 'beef-set' && (
              <div className="space-y-6">
                <BrowserPhishingDefense
                  selectedSystem={selectedSystem}
                  onDrillExecuted={fetchData}
                />
              </div>
            )}

            {activeSocTab === 'zero-trust-deception' && (
              <div className="space-y-6">
                <ZeroTrustDeceptionSuite
                  selectedSystem={selectedSystem}
                  onDrillExecuted={fetchData}
                />
              </div>
            )}

            {activeSocTab === 'upload-scanner' && (
              <div className="space-y-6">
                <FileUploadMalwareGuard
                  selectedSystem={selectedSystem}
                  onScanCompleted={fetchData}
                />
              </div>
            )}

            {activeSocTab === 'traffic' && (
              <div className="space-y-6">
                <TrafficMonitor selectedSystem={selectedSystem || 'ALL'} />
              </div>
            )}

            {activeSocTab === 'scanner' && (
              <div className="space-y-6">
                <SurfaceScanner />
              </div>
            )}

            {activeSocTab === 'zeek' && (
              <div className="space-y-6">
                <ZeekNetworkMonitor />
              </div>
            )}

            {activeSocTab === 'connect' && (
              <div className="space-y-6">
                <ConnectionPanel />
              </div>
            )}
          </>
        )}

      </main>

      {/* Footer with MaSha Tech Innovations Branding */}
      <footer className="bg-slate-900/80 border-t border-slate-800 py-4 px-6 text-xs text-slate-400">
        <div className="max-w-7xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <img src="/logo.jpg" alt="Logo" className="w-6 h-6 object-contain rounded" />
            <span className="font-bold text-slate-200 tracking-wider">THE WATCH</span>
            <span className="text-slate-600">•</span>
            <span className="text-cyan-400 font-semibold tracking-wide">
              Powered by: MaSha Tech Innovations
            </span>
          </div>
          <div className="text-slate-500 font-mono text-[11px] flex items-center gap-2">
            <span>West Africa Time (WAT / UTC+1)</span>
            <span>•</span>
            <span>National Open University SOC</span>
          </div>
        </div>
      </footer>
        </div>
      )}

      {/* Real-time Threat Alert Floating HUD Prompt (Mounted persistently across all screens & tabs when authenticated) */}
      <RealtimeThreatAlertPrompt
        isAuthenticated={Boolean(currentUser)}
        onViewWarRoom={handleViewThreatInWarRoom}
        onAlarmTriggered={handleAutoNavigateOnAlarm}
        onAlertNeutralized={() => fetchData()}
      />

      {/* Global Login Modal */}
      <LoginModal
        isOpen={isLoginModalOpen}
        onClose={() => setIsLoginModalOpen(false)}
        onLoginSuccess={handleLoginSuccess}
      />

      {/* Operator Account Security Modal (Change Password, TOTP 2FA & Test Alert Delivery) */}
      {currentUser && (
        <AccountSecurityModal
          isOpen={isSecurityModalOpen}
          onClose={() => setIsSecurityModalOpen(false)}
          currentUser={currentUser}
          onPasswordChanged={() => {
            setIsSecurityModalOpen(false);
            handleLogout();
            setIsLoginModalOpen(true);
          }}
        />
      )}

      {/* 3-Minute Session Inactivity Timeout Notification Modal */}
      {sessionTimeoutNotice && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/85 backdrop-blur-md animate-fadeIn">
          <div className="relative w-full max-w-sm bg-slate-800 border border-slate-700 rounded-2xl p-6 shadow-2xl text-center space-y-4">
            <div className="w-12 h-12 rounded-2xl bg-yellow-500/10 border border-yellow-500/30 flex items-center justify-center mx-auto text-yellow-400">
              <ShieldAlert className="w-6 h-6 animate-pulse" />
            </div>

            <div>
              <h3 className="text-base font-bold text-slate-100">Session Timed Out</h3>
              <p className="text-xs text-slate-400 mt-1 font-mono">
                For security compliance, your active session was terminated following 3 minutes of inactivity.
              </p>
            </div>

            <button
              onClick={() => {
                setSessionTimeoutNotice(false);
                setIsLoginModalOpen(true);
              }}
              className="w-full py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white border border-blue-500/40 font-bold text-xs transition shadow-sm cursor-pointer"
            >
              Sign In Again
            </button>
          </div>
        </div>
      )}
    </>
  );
};

export default App;
