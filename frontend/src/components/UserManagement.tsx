import React, { useState, useEffect } from 'react';
import { 
  Users, 
  UserPlus, 
  ShieldAlert, 
  ShieldCheck, 
  UserX, 
  CheckCircle2, 
  Clock, 
  RefreshCw, 
  KeyRound, 
  Trash2, 
  Lock, 
  Mail, 
  User as UserIcon, 
  AlertTriangle,
  History,
  Activity,
  Eye,
  MapPin,
  MousePointer,
  Download,
  LogIn,
  LogOut,
  Search,
  Filter,
  ChevronLeft,
  ChevronRight,
  ChevronsLeft,
  ChevronsRight
} from 'lucide-react';
import { api, authStorage } from '../services/api';
import { User, UserAuditLog, AuthSessionUser } from '../types/dashboard';

interface UserManagementProps {
  currentUser: AuthSessionUser;
}

export const UserManagement: React.FC<UserManagementProps> = ({ currentUser }) => {
  const [users, setUsers] = useState<User[]>([]);
  const [auditLogs, setAuditLogs] = useState<UserAuditLog[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [activeSubTab, setActiveSubTab] = useState<'users' | 'audit'>('users');
  const [isCreateModalOpen, setIsCreateModalOpen] = useState(false);
  
  // Create User Form State
  const [newEmail, setNewEmail] = useState('');
  const [newFullName, setNewFullName] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newRole, setNewRole] = useState<'SUPER_ADMIN' | 'SOC_ANALYST' | 'SECURITY_OPERATOR' | 'AUDITOR'>('SOC_ANALYST');
  const [newAllowedSystems, setNewAllowedSystems] = useState('ALL');
  const [formError, setFormError] = useState<string | null>(null);
  const [formSuccess, setFormSuccess] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  // Status Action Feedback
  const [actionFeedback, setActionFeedback] = useState<{ id: string; message: string; type: 'success' | 'error' } | null>(null);

  // Audit Log Filtering, Pagination & Live State
  const [auditSearchTerm, setAuditSearchTerm] = useState('');
  const [auditActionFilter, setAuditActionFilter] = useState<'ALL' | 'LOGIN' | 'LOGOUT' | 'CLICK' | 'DOWNLOAD' | 'ADMIN'>('ALL');
  const [auditSystemFilter, setAuditSystemFilter] = useState<'ALL' | 'NOUN-HRMS' | 'THE_WATCH'>('ALL');
  const [auditPage, setAuditPage] = useState<number>(1);
  const [auditPageSize, setAuditPageSize] = useState<number>(10);
  const [liveStreamConnected, setLiveStreamConnected] = useState(false);

  const fetchData = async () => {
    setIsLoading(true);
    try {
      const [usersRes, auditRes] = await Promise.all([
        api.getUsers(),
        api.getUserAuditLogs(300),
      ]);
      if (usersRes.users) setUsers(usersRes.users);
      if (auditRes.logs) setAuditLogs(auditRes.logs);
    } catch (err) {
      console.error('Failed to load user management data:', err);
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 15000);

    // Real-time SSE stream for User Audit events
    const rawApiUrl = (import.meta as any).env?.VITE_API_URL || '';
    const API_BASE = rawApiUrl ? `${rawApiUrl.replace(/\/$/, '')}/api/v1` : '/api/v1';
    let eventSource: EventSource | null = null;

    try {
      const token = authStorage.getToken();
      if (token) {
        eventSource = new EventSource(`${API_BASE}/threats/stream?token=${encodeURIComponent(token)}`);
      }
      if (eventSource) {
      eventSource.onopen = () => setLiveStreamConnected(true);
      eventSource.addEventListener('user-audit', (e: MessageEvent) => {
        try {
          const incoming: UserAuditLog = JSON.parse(e.data);
          if (incoming && incoming.id) {
            setAuditLogs((prev) => {
              if (prev.some((x) => x.id === incoming.id)) return prev;
              return [incoming, ...prev.slice(0, 300)];
            });
          }
        } catch (err) {
          console.error('[UserAudit] SSE parse error:', err);
        }
      });
      eventSource.onerror = () => setLiveStreamConnected(false);
      }
    } catch (e) {
      console.warn('[UserAudit] SSE connection error:', e);
    }

    return () => {
      clearInterval(interval);
      if (eventSource) eventSource.close();
    };
  }, []);

  const handleToggleStatus = async (user: User) => {
    const nextStatus = user.status === 'ACTIVE' ? 'SUSPENDED' : 'ACTIVE';
    if (user.id === currentUser.id && nextStatus === 'SUSPENDED') {
      alert('You cannot suspend your own Super Admin account.');
      return;
    }

    try {
      const res = await api.updateUserStatus(user.id, nextStatus);
      if (res.success) {
        setActionFeedback({
          id: user.id,
          message: `User ${user.email} is now ${nextStatus}`,
          type: 'success',
        });
        await fetchData();
      }
    } catch (err: any) {
      setActionFeedback({
        id: user.id,
        message: err.message || 'Failed to update status',
        type: 'error',
      });
    }
  };

  const handleDeleteUser = async (user: User) => {
    if (user.id === currentUser.id) {
      alert('You cannot delete your own Super Admin account.');
      return;
    }
    if (!window.confirm(`Are you sure you want to permanently delete user ${user.email}? This will be recorded in the security audit trail.`)) {
      return;
    }

    try {
      const res = await api.deleteUser(user.id);
      if (res.success) {
        await fetchData();
      }
    } catch (err) {
      console.error('Failed to delete user:', err);
    }
  };

  const handleCreateUserSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    setFormSuccess(null);
    setIsSubmitting(true);

    try {
      const res = await api.createUser({
        email: newEmail,
        fullName: newFullName,
        password: newPassword,
        role: newRole,
        allowedSystems: newAllowedSystems,
      });

      if (res.success) {
        setFormSuccess(`User ${newEmail} created successfully.`);
        setNewEmail('');
        setNewFullName('');
        setNewPassword('');
        setNewRole('SOC_ANALYST');
        setNewAllowedSystems('ALL');
        await fetchData();
        setTimeout(() => {
          setIsCreateModalOpen(false);
          setFormSuccess(null);
        }, 1200);
      } else {
        setFormError(res.message || 'Failed to create user account.');
      }
    } catch (err: any) {
      setFormError(err.message || 'An unexpected error occurred.');
    } finally {
      setIsSubmitting(false);
    }
  };

  const activeCount = users.filter((u) => u.status === 'ACTIVE').length;
  const suspendedCount = users.filter((u) => u.status === 'SUSPENDED').length;
  const superAdminCount = users.filter((u) => u.role === 'SUPER_ADMIN').length;

  const filteredAuditLogs = auditLogs.filter((log) => {
    // System Scope filter
    if (auditSystemFilter === 'NOUN-HRMS' && (log.system_id || 'NOUN-HRMS') !== 'NOUN-HRMS') return false;
    if (auditSystemFilter === 'THE_WATCH' && log.system_id !== 'The Watch' && log.system_id !== 'THE_WATCH') return false;

    // Action filter
    if (auditActionFilter === 'LOGIN' && log.action !== 'LOGIN_SUCCESS' && log.action !== 'LOGIN_FAILED') return false;
    if (auditActionFilter === 'LOGOUT' && log.action !== 'LOGOUT') return false;
    if (auditActionFilter === 'CLICK' && log.action !== 'CLICK') return false;
    if (auditActionFilter === 'DOWNLOAD' && log.action !== 'DOWNLOAD') return false;
    if (auditActionFilter === 'ADMIN' && !['ACCOUNT_CREATED', 'ACCOUNT_SUSPENDED', 'ACCOUNT_ACTIVATED', 'ACCOUNT_DELETED'].includes(log.action)) return false;

    if (auditSearchTerm.trim()) {
      const term = auditSearchTerm.toLowerCase();
      const match =
        log.email?.toLowerCase().includes(term) ||
        log.full_name?.toLowerCase().includes(term) ||
        log.role?.toLowerCase().includes(term) ||
        log.system_id?.toLowerCase().includes(term) ||
        log.ip_address?.toLowerCase().includes(term) ||
        log.location?.toLowerCase().includes(term) ||
        log.details?.toLowerCase().includes(term) ||
        log.action?.toLowerCase().includes(term);
      if (!match) return false;
    }
    return true;
  });

  const auditTotalItems = filteredAuditLogs.length;
  const auditTotalPages = Math.max(1, Math.ceil(auditTotalItems / auditPageSize));
  const safeAuditPage = Math.min(auditPage, auditTotalPages);
  const auditStartIndex = (safeAuditPage - 1) * auditPageSize;
  const auditEndIndex = Math.min(auditStartIndex + auditPageSize, auditTotalItems);
  const paginatedAuditLogs = filteredAuditLogs.slice(auditStartIndex, auditEndIndex);

  useEffect(() => {
    setAuditPage(1);
  }, [auditSearchTerm, auditActionFilter, auditSystemFilter, auditPageSize]);

  useEffect(() => {
    if (auditPage > auditTotalPages) {
      setAuditPage(auditTotalPages);
    }
  }, [auditPage, auditTotalPages]);

  const getAuditVisiblePages = (): (number | 'ellipsis')[] => {
    if (auditTotalPages <= 7) {
      return Array.from({ length: auditTotalPages }, (_, idx) => idx + 1);
    }
    const pages: (number | 'ellipsis')[] = [1];
    const windowStart = Math.max(2, safeAuditPage - 1);
    const windowEnd = Math.min(auditTotalPages - 1, safeAuditPage + 1);

    if (windowStart > 2) pages.push('ellipsis');
    for (let p = windowStart; p <= windowEnd; p++) {
      pages.push(p);
    }
    if (windowEnd < auditTotalPages - 1) pages.push('ellipsis');
    pages.push(auditTotalPages);
    return pages;
  };

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 bg-slate-900/80 border border-slate-800 rounded-2xl p-6">
        <div>
          <div className="flex items-center space-x-3">
            <div className="w-10 h-10 rounded-xl bg-indigo-950 border border-indigo-700/50 flex items-center justify-center text-indigo-400">
              <Users className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-xl font-bold text-slate-100 flex items-center space-x-2">
                <span>Super Admin Command & Access Control</span>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-indigo-950 text-indigo-300 border border-indigo-800">
                  SUPER_ADMIN
                </span>
              </h2>
              <p className="text-xs text-slate-400">
                Institutional User Management, Role Authorization, and Live Security Audit Trail (WAT Timezone)
              </p>
            </div>
          </div>
        </div>

        <div className="flex items-center space-x-3">
          <button
            onClick={fetchData}
            className="p-2.5 rounded-xl bg-slate-800/80 hover:bg-slate-700 text-slate-300 transition"
            title="Refresh Users & Audit Logs"
          >
            <RefreshCw className={`w-4 h-4 ${isLoading ? 'animate-spin text-cyan-400' : ''}`} />
          </button>

          <button
            onClick={() => setIsCreateModalOpen(true)}
            className="px-4 py-2.5 rounded-xl bg-gradient-to-r from-indigo-500 to-cyan-500 hover:from-indigo-400 hover:to-cyan-400 text-slate-950 font-bold text-xs flex items-center space-x-2 shadow-lg shadow-indigo-500/20 transition cursor-pointer"
          >
            <UserPlus className="w-4 h-4 text-slate-950" />
            <span>Create New User</span>
          </button>
        </div>
      </div>

      {/* Metrics Row */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
        <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-4">
          <div className="text-xs text-slate-400 font-mono">Total Directory Users</div>
          <div className="text-2xl font-black text-slate-100 font-mono mt-1">{users.length}</div>
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-4">
          <div className="text-xs text-slate-400 font-mono">Active Accounts</div>
          <div className="text-2xl font-black text-emerald-400 font-mono mt-1">{activeCount}</div>
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-4">
          <div className="text-xs text-slate-400 font-mono">Suspended Accounts</div>
          <div className="text-2xl font-black text-rose-400 font-mono mt-1">{suspendedCount}</div>
        </div>

        <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-4">
          <div className="text-xs text-slate-400 font-mono">Super Admins</div>
          <div className="text-2xl font-black text-indigo-400 font-mono mt-1">{superAdminCount}</div>
        </div>
      </div>

      {/* Sub-Tabs: Users Directory vs Audit Trail */}
      <div className="flex overflow-x-auto whitespace-nowrap scrollbar-hide items-center space-x-2 border-b border-slate-800 pb-2" style={{ scrollbarWidth: 'none', msOverflowStyle: 'none' }}>
        <button
          onClick={() => setActiveSubTab('users')}
          className={`px-4 py-2 rounded-xl text-xs font-bold transition flex items-center space-x-2 ${
            activeSubTab === 'users'
              ? 'bg-indigo-950 text-indigo-300 border border-indigo-800 shadow-sm'
              : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
          }`}
        >
          <Users className="w-3.5 h-3.5" />
          <span>User Directory ({users.length})</span>
        </button>

        <button
          onClick={() => setActiveSubTab('audit')}
          className={`px-4 py-2 rounded-xl text-xs font-bold transition flex items-center space-x-2 ${
            activeSubTab === 'audit'
              ? 'bg-indigo-950 text-indigo-300 border border-indigo-800 shadow-sm'
              : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
          }`}
        >
          <History className="w-3.5 h-3.5" />
          <span>Security Audit Trail ({auditLogs.length})</span>
        </button>
      </div>

      {/* SubTab 1: Users Directory */}
      {activeSubTab === 'users' && (
        <div className="bg-slate-900/80 border border-slate-800 rounded-2xl overflow-hidden shadow-xl">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs text-slate-300 font-mono">
              <thead className="bg-slate-950/70 border-b border-slate-800 text-[11px] uppercase text-slate-400">
                <tr>
                  <th className="px-6 py-4">User</th>
                  <th className="px-6 py-4">Role</th>
                  <th className="px-6 py-4">System Scope</th>
                  <th className="px-6 py-4">Status</th>
                  <th className="px-6 py-4">Last Login</th>
                  <th className="px-6 py-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {users.map((user) => {
                  const isSelf = user.id === currentUser.id;
                  return (
                    <tr key={user.id} className="hover:bg-slate-800/40 transition">
                      <td className="px-6 py-4">
                        <div className="font-sans font-bold text-slate-100">{user.full_name}</div>
                        <div className="text-[11px] text-slate-400">{user.email}</div>
                        {isSelf && (
                          <span className="inline-block mt-1 text-[9px] px-1.5 py-0.5 rounded bg-cyan-950 text-cyan-400 border border-cyan-800 font-mono">
                            Current Session
                          </span>
                        )}
                      </td>
                      <td className="px-6 py-4">
                        <span className={`px-2 py-1 rounded text-[10px] font-bold border ${
                          user.role === 'SUPER_ADMIN'
                            ? 'bg-indigo-950 text-indigo-300 border-indigo-700/60'
                            : user.role === 'SOC_ANALYST'
                            ? 'bg-cyan-950 text-cyan-300 border-cyan-700/60'
                            : user.role === 'SECURITY_OPERATOR'
                            ? 'bg-amber-950 text-amber-300 border-amber-700/60'
                            : 'bg-slate-800 text-slate-300 border-slate-700'
                        }`}>
                          {user.role}
                        </span>
                      </td>
                      <td className="px-6 py-4">
                        <span className="text-slate-300 bg-slate-950 px-2 py-1 rounded border border-slate-800 text-[11px]">
                          {user.allowed_systems}
                        </span>
                      </td>
                      <td className="px-6 py-4">
                        <span className={`inline-flex items-center space-x-1.5 px-2.5 py-1 rounded-full text-[10px] font-bold ${
                          user.status === 'ACTIVE'
                            ? 'bg-emerald-950/80 text-emerald-400 border border-emerald-800/60'
                            : 'bg-rose-950/80 text-rose-400 border border-rose-800/60'
                        }`}>
                          <span className={`w-1.5 h-1.5 rounded-full ${user.status === 'ACTIVE' ? 'bg-emerald-400' : 'bg-rose-400'}`} />
                          <span>{user.status}</span>
                        </span>
                      </td>
                      <td className="px-6 py-4 text-[11px]">
                        <div>{user.last_login_at ? new Date(user.last_login_at).toLocaleString() : 'Never logged in'}</div>
                        {user.last_login_ip && (
                          <div className="text-[10px] text-slate-500 font-mono mt-0.5">IP: {user.last_login_ip}</div>
                        )}
                      </td>
                      <td className="px-6 py-4 text-right">
                        <div className="flex items-center justify-end space-x-2">
                          <button
                            onClick={() => handleToggleStatus(user)}
                            disabled={isSelf}
                            className={`px-2.5 py-1 rounded-lg text-[10px] font-bold transition border cursor-pointer ${
                              user.status === 'ACTIVE'
                                ? 'bg-rose-950/40 hover:bg-rose-900/60 text-rose-300 border-rose-800/50'
                                : 'bg-emerald-950/40 hover:bg-emerald-900/60 text-emerald-300 border-emerald-800/50'
                            } ${isSelf ? 'opacity-40 cursor-not-allowed' : ''}`}
                            title={isSelf ? 'Cannot suspend your own account' : `Set to ${user.status === 'ACTIVE' ? 'SUSPENDED' : 'ACTIVE'}`}
                          >
                            {user.status === 'ACTIVE' ? 'Suspend' : 'Activate'}
                          </button>

                          <button
                            onClick={() => handleDeleteUser(user)}
                            disabled={isSelf}
                            className={`p-1.5 rounded-lg text-slate-400 hover:text-rose-400 hover:bg-rose-950/50 border border-transparent hover:border-rose-900/50 transition ${
                              isSelf ? 'opacity-40 cursor-not-allowed' : 'cursor-pointer'
                            }`}
                            title={isSelf ? 'Cannot delete your own account' : 'Delete user'}
                          >
                            <Trash2 className="w-4 h-4" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* SubTab 2: Live Security Audit Trail */}
      {activeSubTab === 'audit' && (
        <div className="bg-slate-900/80 border border-slate-800 rounded-2xl overflow-hidden shadow-xl space-y-4 p-4 sm:p-5">
          {/* Header & Live Stream Badge */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
            <div>
              <div className="text-xs sm:text-sm font-mono font-bold text-slate-100 flex items-center space-x-2">
                <ShieldAlert className="w-4 h-4 text-cyan-400" />
                <span>REAL-TIME PLATFORM ACTIVITY & SECURITY AUDIT DESK (WAT / UTC+1)</span>
              </div>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Monitoring and recording every login, logout, click, and download across all platform users with IP, staff name, system role, date/time, and geographic location in real time.
              </p>
            </div>
            
            <div className="flex items-center flex-wrap gap-2 shrink-0">
              <button
                onClick={() => {
                  const scope = auditSystemFilter === 'ALL' ? undefined : auditSystemFilter;
                  api.downloadPdfReport({ systemId: scope });
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-[11px] font-mono font-bold bg-indigo-600 hover:bg-indigo-500 text-white shadow-md shadow-indigo-600/20 transition cursor-pointer"
                title="Download Full Security & Audit Report (PDF)"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Download Report (PDF)</span>
              </button>
              <button
                onClick={() => {
                  const scope = auditSystemFilter === 'ALL' ? undefined : auditSystemFilter;
                  api.downloadAuditCsvReport(scope);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-[11px] font-mono font-bold bg-emerald-600 hover:bg-emerald-500 text-slate-950 shadow-md shadow-emerald-600/20 transition cursor-pointer"
                title="Download User Activity Audit Trail (CSV)"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Export Audit (CSV)</span>
              </button>
              <span className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[10px] font-mono font-bold border ${
                liveStreamConnected 
                  ? 'bg-emerald-950/70 border-emerald-800 text-emerald-300' 
                  : 'bg-amber-950/70 border-amber-800 text-amber-300'
              }`}>
                <span className={`w-1.5 h-1.5 rounded-full ${liveStreamConnected ? 'bg-emerald-400 animate-pulse' : 'bg-amber-400'}`} />
                {liveStreamConnected ? 'REAL-TIME STREAM CONNECTED' : 'POLLING LIVE EVENTS'}
              </span>
              <button
                onClick={fetchData}
                disabled={isLoading}
                className="p-1.5 rounded-lg bg-slate-800 text-slate-300 hover:text-white hover:bg-slate-700 transition cursor-pointer"
                title="Refresh audit trail"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin' : ''}`} />
              </button>
            </div>
          </div>

          {/* Filter Bar & Search */}
          <div className="flex flex-col gap-3 bg-slate-950/60 p-3 rounded-xl border border-slate-800/80">
            {/* System Scope Tabs */}
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-2 border-b border-slate-800/60">
              <div className="flex items-center gap-1.5 flex-wrap">
                <span className="text-[11px] text-slate-400 mr-1 flex items-center gap-1 font-semibold">
                  <Activity className="w-3.5 h-3.5 text-emerald-400" />
                  <span>Monitored System:</span>
                </span>
                {[
                  { key: 'ALL', label: `All Systems (${auditLogs.length})` },
                  { 
                    key: 'NOUN-HRMS', 
                    label: `NOUN-HRMS (${auditLogs.filter(l => (l.system_id || 'NOUN-HRMS') === 'NOUN-HRMS').length})` 
                  },
                  { 
                    key: 'THE_WATCH', 
                    label: `The Watch SOC (${auditLogs.filter(l => l.system_id === 'The Watch' || l.system_id === 'THE_WATCH').length})` 
                  },
                ].map((s) => (
                  <button
                    key={s.key}
                    onClick={() => setAuditSystemFilter(s.key as any)}
                    className={`px-3 py-1 rounded-lg text-xs font-mono font-semibold transition ${
                      auditSystemFilter === s.key
                        ? 'bg-emerald-600 text-slate-950 font-bold shadow-md shadow-emerald-600/30'
                        : 'bg-slate-900 text-slate-400 hover:text-slate-200 hover:bg-slate-800 border border-slate-800'
                    }`}
                  >
                    {s.label}
                  </button>
                ))}
              </div>

              {/* Search Input */}
              <div className="relative min-w-[240px]">
                <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-2.5 pointer-events-none" />
                <input
                  type="text"
                  placeholder="Search staff, role, IP, location..."
                  value={auditSearchTerm}
                  onChange={(e) => setAuditSearchTerm(e.target.value)}
                  className="w-full bg-slate-900 border border-slate-700/80 rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 font-mono"
                />
                {auditSearchTerm && (
                  <button
                    onClick={() => setAuditSearchTerm('')}
                    className="absolute right-2.5 top-2 text-xs text-slate-500 hover:text-slate-300"
                  >
                    ✕
                  </button>
                )}
              </div>
            </div>

            {/* Action Event Filters */}
            <div className="flex items-center gap-1.5 flex-wrap">
              <span className="text-[11px] text-slate-400 mr-1 flex items-center gap-1">
                <Filter className="w-3 h-3 text-cyan-400" />
                <span>Action:</span>
              </span>
              {[
                { key: 'ALL', label: 'All Actions' },
                { key: 'LOGIN', label: 'Logins' },
                { key: 'LOGOUT', label: 'Logouts' },
                { key: 'CLICK', label: 'Clicks' },
                { key: 'DOWNLOAD', label: 'Downloads' },
                { key: 'ADMIN', label: 'Admin Actions' },
              ].map((f) => (
                <button
                  key={f.key}
                  onClick={() => setAuditActionFilter(f.key as any)}
                  className={`px-2.5 py-1 rounded-lg text-[11px] font-mono transition ${
                    auditActionFilter === f.key
                      ? 'bg-cyan-600 text-white font-bold shadow-md shadow-cyan-600/20'
                      : 'bg-slate-800/80 text-slate-400 hover:text-slate-200 hover:bg-slate-800'
                  }`}
                >
                  {f.label}
                </button>
              ))}
            </div>
          </div>

          {/* Audit Log Table */}
          <div className="overflow-x-auto rounded-xl border border-slate-800">
            <table className="w-full text-left text-xs text-slate-300 font-mono">
              <thead className="bg-slate-950 border-b border-slate-800 text-[11px] uppercase text-slate-400">
                <tr>
                  <th className="px-3.5 py-3 whitespace-nowrap">Timestamp (WAT)</th>
                  <th className="px-3.5 py-3 whitespace-nowrap">System Scope</th>
                  <th className="px-3.5 py-3 whitespace-nowrap">Action</th>
                  <th className="px-3.5 py-3 whitespace-nowrap">Staff Name & Email</th>
                  <th className="px-3.5 py-3 whitespace-nowrap">System Role</th>
                  <th className="px-3.5 py-3 whitespace-nowrap">Geographical Location</th>
                  <th className="px-3.5 py-3 whitespace-nowrap">Client IP</th>
                  <th className="px-3.5 py-3 min-w-[200px]">Action Details / Target</th>
                  <th className="px-3.5 py-3 whitespace-nowrap">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 bg-slate-900/40">
                {paginatedAuditLogs.length === 0 ? (
                  <tr>
                    <td colSpan={9} className="px-4 py-8 text-center text-slate-500 font-semibold">
                      No platform activity records matching active filters.
                    </td>
                  </tr>
                ) : (
                  paginatedAuditLogs.map((log) => {
                    const role = log.role || 'SOC_ANALYST';
                    const location = log.location || (log.geo_city ? `${log.geo_city}, ${log.geo_country}` : 'Abuja, Nigeria (AS37154)');
                    const fullName = log.full_name || (log.email ? log.email.split('@')[0] : 'Unknown Staff');

                    return (
                      <tr key={log.id} className="hover:bg-slate-800/50 transition">
                        {/* Timestamp in WAT */}
                        <td className="px-3.5 py-3 text-[11px] text-cyan-400 whitespace-nowrap font-semibold">
                          {log.created_at_wat || 'WAT'}
                        </td>

                        {/* System Scope */}
                        <td className="px-3.5 py-3 whitespace-nowrap">
                          {(log.system_id || 'NOUN-HRMS') === 'NOUN-HRMS' ? (
                            <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-950 text-emerald-300 border border-emerald-800">
                              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse"></span>
                              NOUN-HRMS
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-bold bg-indigo-950 text-indigo-300 border border-indigo-800">
                              {log.system_id || 'The Watch'}
                            </span>
                          )}
                        </td>

                        {/* Action Badge */}
                        <td className="px-3.5 py-3 whitespace-nowrap">
                          {log.action === 'LOGIN_SUCCESS' && (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-950 text-emerald-300 border border-emerald-800">
                              <LogIn className="w-3 h-3" /> LOGIN
                            </span>
                          )}
                          {log.action === 'LOGIN_FAILED' && (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-bold bg-rose-950 text-rose-300 border border-rose-800">
                              <ShieldAlert className="w-3 h-3" /> LOGIN FAILED
                            </span>
                          )}
                          {log.action === 'LOGOUT' && (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-bold bg-slate-800 text-slate-300 border border-slate-700">
                              <LogOut className="w-3 h-3" /> LOGOUT
                            </span>
                          )}
                          {log.action === 'CLICK' && (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-bold bg-cyan-950 text-cyan-300 border border-cyan-800">
                              <MousePointer className="w-3 h-3" /> CLICK
                            </span>
                          )}
                          {log.action === 'DOWNLOAD' && (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-bold bg-purple-950 text-purple-300 border border-purple-800">
                              <Download className="w-3 h-3" /> DOWNLOAD
                            </span>
                          )}
                          {log.action === 'ACCOUNT_CREATED' && (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-bold bg-indigo-950 text-indigo-300 border border-indigo-800">
                              <UserPlus className="w-3 h-3" /> USER CREATED
                            </span>
                          )}
                          {log.action === 'ACCOUNT_SUSPENDED' && (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-bold bg-amber-950 text-amber-300 border border-amber-800">
                              <UserX className="w-3 h-3" /> USER SUSPENDED
                            </span>
                          )}
                          {log.action === 'ACCOUNT_ACTIVATED' && (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-950 text-emerald-300 border border-emerald-800">
                              <ShieldCheck className="w-3 h-3" /> USER ACTIVATED
                            </span>
                          )}
                          {log.action === 'ACCOUNT_DELETED' && (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-bold bg-rose-950 text-rose-300 border border-rose-800">
                              <Trash2 className="w-3 h-3" /> USER DELETED
                            </span>
                          )}
                          {!['LOGIN_SUCCESS', 'LOGIN_FAILED', 'LOGOUT', 'CLICK', 'DOWNLOAD', 'ACCOUNT_CREATED', 'ACCOUNT_SUSPENDED', 'ACCOUNT_ACTIVATED', 'ACCOUNT_DELETED'].includes(log.action) && (
                            <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-slate-800 text-slate-300 border border-slate-700">
                              {log.action}
                            </span>
                          )}
                        </td>

                        {/* Staff Name & Email */}
                        <td className="px-3.5 py-3 whitespace-nowrap">
                          <div className="font-semibold text-slate-100 flex items-center gap-1.5">
                            <UserIcon className="w-3.5 h-3.5 text-slate-400" />
                            <span>{fullName}</span>
                          </div>
                          <div className="text-[10px] text-slate-400 font-mono mt-0.5">{log.email}</div>
                        </td>

                        {/* System Role */}
                        <td className="px-3.5 py-3 whitespace-nowrap">
                          <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                            role === 'SUPER_ADMIN' || role === 'SUPER_USER'
                              ? 'bg-purple-950/90 text-purple-300 border-purple-700'
                              : role === 'VICE_CHANCELLOR'
                              ? 'bg-amber-950/90 text-amber-300 border-amber-600'
                              : role === 'REGISTRAR'
                              ? 'bg-indigo-950/90 text-indigo-300 border-indigo-700'
                              : role === 'DIRECTOR'
                              ? 'bg-blue-950/90 text-blue-300 border-blue-700'
                              : role === 'UNIT_HEAD'
                              ? 'bg-teal-950/90 text-teal-300 border-teal-700'
                              : role === 'HR_ADMIN'
                              ? 'bg-cyan-950/90 text-cyan-300 border-cyan-700'
                              : role === 'BURSARY'
                              ? 'bg-emerald-950/90 text-emerald-300 border-emerald-700'
                              : role === 'AUDIT' || role === 'AUDITOR'
                              ? 'bg-yellow-950/90 text-yellow-300 border-yellow-700'
                              : role === 'STUDY_CENTER_MANAGER'
                              ? 'bg-sky-950/90 text-sky-300 border-sky-700'
                              : role === 'SOC_ANALYST'
                              ? 'bg-cyan-950/80 text-cyan-300 border-cyan-800'
                              : role === 'SECURITY_OPERATOR'
                              ? 'bg-blue-950/80 text-blue-300 border-blue-800'
                              : 'bg-slate-800 text-slate-300 border-slate-700'
                          }`}>
                            {role.replace(/_/g, ' ')}
                          </span>
                        </td>

                        {/* Location */}
                        <td className="px-3.5 py-3 text-slate-300 text-[11px] whitespace-nowrap">
                          <div className="flex items-center gap-1.5 text-slate-200">
                            <MapPin className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                            <span>{location}</span>
                          </div>
                        </td>

                        {/* Client IP */}
                        <td className="px-3.5 py-3 text-slate-400 whitespace-nowrap font-mono text-[11px]">
                          {log.ip_address}
                        </td>

                        {/* Action Details */}
                        <td className="px-3.5 py-3 text-slate-300 text-[11px] max-w-xs break-words">
                          {log.details || 'N/A'}
                        </td>

                        {/* Status */}
                        <td className="px-3.5 py-3 whitespace-nowrap">
                          <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                            log.status === 'SUCCESS'
                              ? 'text-emerald-400 bg-emerald-950/60 border border-emerald-800/50'
                              : log.status === 'FAILED'
                              ? 'text-rose-400 bg-rose-950/60 border border-rose-800/50'
                              : 'text-amber-400 bg-amber-950/60 border border-amber-800/50'
                          }`}>
                            {log.status}
                          </span>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          {/* Audit Trail Pagination Controls */}
          {auditTotalItems > 0 && (
            <nav
              aria-label="Platform activity and security audit pagination"
              className="pt-2 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs font-mono"
            >
              <div className="flex flex-wrap items-center gap-3 text-slate-400">
                <span>
                  Showing <span className="font-bold text-slate-200">{auditStartIndex + 1}</span>–
                  <span className="font-bold text-slate-200">{auditEndIndex}</span> of{' '}
                  <span className="font-bold text-slate-200">{auditTotalItems}</span> events
                </span>
                <label className="flex items-center gap-1.5">
                  <span className="text-slate-400">Rows:</span>
                  <select
                    value={auditPageSize}
                    onChange={(e) => setAuditPageSize(Number(e.target.value))}
                    aria-label="Audit events per page"
                    className="bg-slate-950 border border-slate-700 rounded-md px-2 py-1 text-slate-200 font-semibold focus:outline-none focus:border-cyan-500 cursor-pointer"
                  >
                    {[10, 25, 50].map((size) => (
                      <option key={size} value={size}>
                        {size}
                      </option>
                    ))}
                  </select>
                </label>
              </div>

              <div className="flex items-center gap-1 flex-wrap">
                <button
                  type="button"
                  onClick={() => setAuditPage(1)}
                  disabled={safeAuditPage === 1}
                  aria-label="First page"
                  title="First page"
                  className="p-1.5 rounded-lg bg-slate-950 border border-slate-700 text-slate-300 hover:bg-slate-800 hover:text-white disabled:opacity-40 disabled:cursor-not-allowed transition cursor-pointer"
                >
                  <ChevronsLeft className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => setAuditPage((p) => Math.max(1, p - 1))}
                  disabled={safeAuditPage === 1}
                  aria-label="Previous page"
                  title="Previous page"
                  className="px-2 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-slate-300 hover:bg-slate-800 hover:text-white disabled:opacity-40 disabled:cursor-not-allowed transition flex items-center gap-1 font-semibold cursor-pointer"
                >
                  <ChevronLeft className="w-3.5 h-3.5" />
                  <span className="hidden sm:inline">Prev</span>
                </button>

                <div className="flex items-center gap-1 mx-1">
                  {getAuditVisiblePages().map((item, idx) =>
                    item === 'ellipsis' ? (
                      <span key={`audit-ellipsis-${idx}`} className="px-1.5 text-slate-500 select-none">
                        …
                      </span>
                    ) : (
                      <button
                        key={item}
                        type="button"
                        onClick={() => setAuditPage(item)}
                        aria-current={safeAuditPage === item ? 'page' : undefined}
                        className={`min-w-[28px] h-7 px-2 rounded-lg font-bold transition cursor-pointer ${
                          safeAuditPage === item
                            ? 'bg-cyan-600 text-white border border-cyan-500 shadow shadow-cyan-600/20'
                            : 'bg-slate-950 border border-slate-700 text-slate-300 hover:bg-slate-800 hover:text-white'
                        }`}
                      >
                        {item}
                      </button>
                    )
                  )}
                </div>

                <button
                  type="button"
                  onClick={() => setAuditPage((p) => Math.min(auditTotalPages, p + 1))}
                  disabled={safeAuditPage === auditTotalPages}
                  aria-label="Next page"
                  title="Next page"
                  className="px-2 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-slate-300 hover:bg-slate-800 hover:text-white disabled:opacity-40 disabled:cursor-not-allowed transition flex items-center gap-1 font-semibold cursor-pointer"
                >
                  <span className="hidden sm:inline">Next</span>
                  <ChevronRight className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  onClick={() => setAuditPage(auditTotalPages)}
                  disabled={safeAuditPage === auditTotalPages}
                  aria-label="Last page"
                  title="Last page"
                  className="p-1.5 rounded-lg bg-slate-950 border border-slate-700 text-slate-300 hover:bg-slate-800 hover:text-white disabled:opacity-40 disabled:cursor-not-allowed transition cursor-pointer"
                >
                  <ChevronsRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </nav>
          )}
        </div>
      )}

      {/* Modal: Create New User */}
      {isCreateModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-0 sm:p-4 bg-slate-950/80 backdrop-blur-md animate-fadeIn">
          <div className="relative w-full h-full sm:h-auto max-w-lg bg-slate-900 border-0 sm:border border-indigo-800/60 rounded-none sm:rounded-2xl shadow-2xl shadow-indigo-950/80 overflow-y-auto overflow-hidden flex flex-col justify-start sm:block">
            <div className="px-6 py-4 bg-slate-800/80 border-b border-slate-700/80 flex items-center justify-between">
              <div className="flex items-center space-x-2.5">
                <UserPlus className="w-5 h-5 text-indigo-400" />
                <h3 className="font-bold text-slate-100 text-sm">Provision New SOC User</h3>
              </div>
              <button
                onClick={() => setIsCreateModalOpen(false)}
                className="text-slate-400 hover:text-slate-100 transition"
              >
                ✕
              </button>
            </div>

            <form onSubmit={handleCreateUserSubmit} className="p-6 space-y-4">
              {formError && (
                <div className="p-3 rounded-xl bg-rose-950/80 border border-rose-800 text-rose-300 text-xs flex items-center space-x-2">
                  <AlertTriangle className="w-4 h-4 shrink-0" />
                  <span>{formError}</span>
                </div>
              )}

              {formSuccess && (
                <div className="p-3 rounded-xl bg-emerald-950/80 border border-emerald-800 text-emerald-300 text-xs flex items-center space-x-2">
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                  <span>{formSuccess}</span>
                </div>
              )}

              {/* Full Name */}
              <div className="space-y-1">
                <label className="text-xs font-medium text-slate-300">Staff Full Name</label>
                <div className="relative">
                  <UserIcon className="w-4 h-4 text-slate-500 absolute left-3 top-3 pointer-events-none" />
                  <input
                    type="text"
                    required
                    value={newFullName}
                    onChange={(e) => setNewFullName(e.target.value)}
                    placeholder="e.g. Dr. Samuel Okafor"
                    className="w-full pl-9 pr-3 py-2 bg-slate-950 border border-slate-700 rounded-xl text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-indigo-500"
                  />
                </div>
              </div>

              {/* Email */}
              <div className="space-y-1">
                <label className="text-xs font-medium text-slate-300">Institutional Email</label>
                <div className="relative">
                  <Mail className="w-4 h-4 text-slate-500 absolute left-3 top-3 pointer-events-none" />
                  <input
                    type="email"
                    required
                    value={newEmail}
                    onChange={(e) => setNewEmail(e.target.value)}
                    placeholder="s.okafor@noun.edu.ng"
                    className="w-full pl-9 pr-3 py-2 bg-slate-950 border border-slate-700 rounded-xl text-xs text-slate-100 placeholder-slate-500 font-mono focus:outline-none focus:border-indigo-500"
                  />
                </div>
              </div>

              {/* Password */}
              <div className="space-y-1">
                <label className="text-xs font-medium text-slate-300">Initial Password (min. 8 characters)</label>
                <div className="relative">
                  <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-3 pointer-events-none" />
                  <input
                    type="password"
                    required
                    minLength={8}
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    placeholder="••••••••••••"
                    className="w-full pl-9 pr-3 py-2 bg-slate-950 border border-slate-700 rounded-xl text-xs text-slate-100 placeholder-slate-500 font-mono focus:outline-none focus:border-indigo-500"
                  />
                </div>
              </div>

              {/* Role */}
              <div className="grid grid-cols-2 gap-3">
                <div className="space-y-1">
                  <label className="text-xs font-medium text-slate-300">SOC Role</label>
                  <select
                    value={newRole}
                    onChange={(e: any) => setNewRole(e.target.value)}
                    className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded-xl text-xs text-slate-100 focus:outline-none focus:border-indigo-500 font-mono"
                  >
                    <option value="SOC_ANALYST">SOC Analyst</option>
                    <option value="SECURITY_OPERATOR">Security Operator</option>
                    <option value="AUDITOR">Compliance Auditor</option>
                    <option value="SUPER_ADMIN">Super Admin</option>
                  </select>
                </div>

                <div className="space-y-1">
                  <label className="text-xs font-medium text-slate-300">Monitored Systems Scope</label>
                  <select
                    value={newAllowedSystems}
                    onChange={(e) => setNewAllowedSystems(e.target.value)}
                    className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded-xl text-xs text-slate-100 focus:outline-none focus:border-indigo-500 font-mono"
                  >
                    <option value="ALL">ALL Systems (Universal)</option>
                    <option value="NOUN-HRMS">NOUN-HRMS Only</option>
                    <option value="Clinic-EHR">Clinic-EHR Only</option>
                    <option value="Security-Dispatch">Security-Dispatch Only</option>
                  </select>
                </div>
              </div>

              {/* Action Buttons */}
              <div className="pt-2 flex items-center justify-end space-x-3">
                <button
                  type="button"
                  onClick={() => setIsCreateModalOpen(false)}
                  className="px-4 py-2 rounded-xl text-xs text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={isSubmitting}
                  className="px-5 py-2.5 rounded-xl bg-gradient-to-r from-indigo-500 to-cyan-500 hover:from-indigo-400 hover:to-cyan-400 text-slate-950 font-bold text-xs flex items-center space-x-2 transition shadow-lg shadow-indigo-500/25 disabled:opacity-50 cursor-pointer"
                >
                  {isSubmitting ? (
                    <div className="w-4 h-4 border-2 border-slate-950 border-t-transparent rounded-full animate-spin" />
                  ) : (
                    <>
                      <KeyRound className="w-4 h-4" />
                      <span>Provision User</span>
                    </>
                  )}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
