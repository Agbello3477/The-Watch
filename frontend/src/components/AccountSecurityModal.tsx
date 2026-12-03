import React, { useState, useEffect } from 'react';
import {
  X,
  ShieldCheck,
  KeyRound,
  Smartphone,
  BellRing,
  CheckCircle2,
  AlertTriangle,
  Copy,
  Check,
  Lock,
} from 'lucide-react';
import { api } from '../services/api';
import { AuthSessionUser } from '../types/dashboard';

interface AccountSecurityModalProps {
  isOpen: boolean;
  onClose: () => void;
  currentUser: AuthSessionUser;
  onPasswordChanged: () => void;
}

export const AccountSecurityModal: React.FC<AccountSecurityModalProps> = ({
  isOpen,
  onClose,
  currentUser,
  onPasswordChanged,
}) => {
  const [activeTab, setActiveTab] = useState<'password' | '2fa' | 'alerts'>('password');

  // Password state
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [pwLoading, setPwLoading] = useState(false);
  const [pwMessage, setPwMessage] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  // 2FA state
  const [totpEnabled, setTotpEnabled] = useState(Boolean(currentUser.totpEnabled));
  const [setupSecret, setSetupSecret] = useState<string | null>(null);
  const [setupUri, setSetupUri] = useState<string | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [disablePw, setDisablePw] = useState('');
  const [mfaLoading, setMfaLoading] = useState(false);
  const [mfaMessage, setMfaMessage] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const [copiedSecret, setCopiedSecret] = useState(false);

  // Test Alert Delivery state
  const [alertLoading, setAlertLoading] = useState(false);
  const [alertResult, setAlertResult] = useState<string | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    api.get2faStatus()
      .then((res) => setTotpEnabled(Boolean(res.enabled)))
      .catch(() => {});
  }, [isOpen]);

  if (!isOpen) return null;

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setPwMessage(null);
    if (newPassword.length < 10) {
      setPwMessage({ type: 'err', text: 'New password must be at least 10 characters long.' });
      return;
    }
    if (newPassword !== confirmPassword) {
      setPwMessage({ type: 'err', text: 'New password and confirmation do not match.' });
      return;
    }
    setPwLoading(true);
    try {
      const res = await api.changePassword(currentPassword, newPassword);
      if (res.success) {
        setPwMessage({ type: 'ok', text: res.message || 'Password updated. All older tokens revoked.' });
        setCurrentPassword('');
        setNewPassword('');
        setConfirmPassword('');
        setTimeout(() => {
          onPasswordChanged();
        }, 1200);
      } else {
        setPwMessage({ type: 'err', text: res.error || 'Failed to update password.' });
      }
    } catch (err: any) {
      setPwMessage({ type: 'err', text: err.message || 'Network error updating password.' });
    } finally {
      setPwLoading(false);
    }
  };

  const handleStart2faSetup = async () => {
    setMfaLoading(true);
    setMfaMessage(null);
    try {
      const res = await api.setup2fa();
      if (res.success && res.secret) {
        setSetupSecret(res.secret);
        setSetupUri(res.otpAuthUri || null);
      } else {
        setMfaMessage({ type: 'err', text: res.error || 'Failed to initialize 2FA setup.' });
      }
    } catch {
      setMfaMessage({ type: 'err', text: 'Network error starting 2FA setup.' });
    } finally {
      setMfaLoading(false);
    }
  };

  const handleEnable2fa = async (e: React.FormEvent) => {
    e.preventDefault();
    setMfaLoading(true);
    setMfaMessage(null);
    try {
      const res = await api.enable2fa(totpCode.trim());
      if (res.success) {
        setTotpEnabled(true);
        setSetupSecret(null);
        setSetupUri(null);
        setTotpCode('');
        setMfaMessage({ type: 'ok', text: res.message || 'TOTP 2FA enabled.' });
      } else {
        setMfaMessage({ type: 'err', text: res.error || 'Invalid 6-digit code.' });
      }
    } catch {
      setMfaMessage({ type: 'err', text: 'Network error enabling 2FA.' });
    } finally {
      setMfaLoading(false);
    }
  };

  const handleDisable2fa = async (e: React.FormEvent) => {
    e.preventDefault();
    setMfaLoading(true);
    setMfaMessage(null);
    try {
      const res = await api.disable2fa(disablePw);
      if (res.success) {
        setTotpEnabled(false);
        setDisablePw('');
        setMfaMessage({ type: 'ok', text: res.message || '2FA disabled.' });
      } else {
        setMfaMessage({ type: 'err', text: res.error || 'Could not disable 2FA.' });
      }
    } catch {
      setMfaMessage({ type: 'err', text: 'Network error disabling 2FA.' });
    } finally {
      setMfaLoading(false);
    }
  };

  const handleTestAlertDelivery = async () => {
    setAlertLoading(true);
    setAlertResult(null);
    try {
      const res = await api.sendTestAlertDelivery();
      if (res.success) {
        setAlertResult(`Test Alert dispatched at ${res.timestampWat} to Phone (${res.dispatch?.phoneTarget}) & Email (${res.dispatch?.emailTarget}).`);
      } else {
        setAlertResult('Alert dispatch failed — check backend logs.');
      }
    } catch {
      setAlertResult('Network error sending test alert.');
    } finally {
      setAlertLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/85 backdrop-blur-md">
      <div className="w-full max-w-lg bg-slate-900 border border-slate-700 rounded-2xl shadow-2xl overflow-hidden">
        {/* Header */}
        <div className="px-5 py-4 bg-slate-950 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-blue-500/10 border border-blue-500/30 flex items-center justify-center">
              <ShieldCheck className="w-5 h-5 text-blue-400" />
            </div>
            <div>
              <h3 className="text-sm font-bold text-slate-100">Operator Account Security &amp; Alert Verification</h3>
              <p className="text-[11px] text-slate-400 font-mono">{currentUser.email} • {currentUser.role}</p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800 transition cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Sub-Tabs */}
        <div className="flex border-b border-slate-800 bg-slate-950/60">
          <button
            onClick={() => setActiveTab('password')}
            className={`flex-1 py-2.5 text-xs font-bold font-mono flex items-center justify-center gap-1.5 transition cursor-pointer ${
              activeTab === 'password' ? 'text-blue-400 border-b-2 border-blue-500 bg-slate-900' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Lock className="w-3.5 h-3.5" />
            <span>Change Password</span>
          </button>
          <button
            onClick={() => setActiveTab('2fa')}
            className={`flex-1 py-2.5 text-xs font-bold font-mono flex items-center justify-center gap-1.5 transition cursor-pointer ${
              activeTab === '2fa' ? 'text-blue-400 border-b-2 border-blue-500 bg-slate-900' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Smartphone className="w-3.5 h-3.5" />
            <span>2FA Authenticator</span>
          </button>
          <button
            onClick={() => setActiveTab('alerts')}
            className={`flex-1 py-2.5 text-xs font-bold font-mono flex items-center justify-center gap-1.5 transition cursor-pointer ${
              activeTab === 'alerts' ? 'text-blue-400 border-b-2 border-blue-500 bg-slate-900' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <BellRing className="w-3.5 h-3.5" />
            <span>Test Alert Delivery</span>
          </button>
        </div>

        <div className="p-5 space-y-4">
          {/* TAB 1: CHANGE PASSWORD */}
          {activeTab === 'password' && (
            <form onSubmit={handleChangePassword} className="space-y-3.5">
              {pwMessage && (
                <div
                  className={`p-3 rounded-xl text-xs font-mono border flex items-center gap-2 ${
                    pwMessage.type === 'ok'
                      ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
                      : 'bg-red-500/10 border-red-500/30 text-red-400'
                  }`}
                >
                  {pwMessage.type === 'ok' ? <CheckCircle2 className="w-4 h-4 shrink-0" /> : <AlertTriangle className="w-4 h-4 shrink-0" />}
                  <span>{pwMessage.text}</span>
                </div>
              )}

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Current Password</label>
                <input
                  type="password"
                  required
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded-xl text-xs text-slate-100 font-mono"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">New Password (min 10 characters)</label>
                <input
                  type="password"
                  required
                  minLength={10}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded-xl text-xs text-slate-100 font-mono"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Confirm New Password</label>
                <input
                  type="password"
                  required
                  minLength={10}
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  className="w-full px-3 py-2 bg-slate-950 border border-slate-700 rounded-xl text-xs text-slate-100 font-mono"
                />
              </div>

              <button
                type="submit"
                disabled={pwLoading}
                className="w-full py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-bold font-mono transition cursor-pointer"
              >
                {pwLoading ? 'Updating Password & Revoking Old Tokens...' : 'Update Password & Revoke All Previous Sessions'}
              </button>
            </form>
          )}

          {/* TAB 2: TOTP 2FA */}
          {activeTab === '2fa' && (
            <div className="space-y-4">
              {mfaMessage && (
                <div
                  className={`p-3 rounded-xl text-xs font-mono border flex items-center gap-2 ${
                    mfaMessage.type === 'ok'
                      ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
                      : 'bg-red-500/10 border-red-500/30 text-red-400'
                  }`}
                >
                  {mfaMessage.type === 'ok' ? <CheckCircle2 className="w-4 h-4 shrink-0" /> : <AlertTriangle className="w-4 h-4 shrink-0" />}
                  <span>{mfaMessage.text}</span>
                </div>
              )}

              <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 flex items-center justify-between">
                <div>
                  <div className="text-xs font-bold text-slate-100">TOTP Two-Factor Authentication</div>
                  <div className="text-[11px] text-slate-400">Works with Google Authenticator, Microsoft Authenticator &amp; Authy</div>
                </div>
                <span
                  className={`px-2.5 py-1 rounded-full text-[10px] font-mono font-bold border ${
                    totpEnabled
                      ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                      : 'bg-slate-800 text-slate-400 border-slate-700'
                  }`}
                >
                  {totpEnabled ? 'ENABLED' : 'DISABLED'}
                </span>
              </div>

              {!totpEnabled && !setupSecret && (
                <button
                  onClick={handleStart2faSetup}
                  disabled={mfaLoading}
                  className="w-full py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-xs font-bold font-mono transition cursor-pointer flex items-center justify-center gap-2"
                >
                  <KeyRound className="w-4 h-4" />
                  <span>Generate Authenticator Secret Key</span>
                </button>
              )}

              {!totpEnabled && setupSecret && (
                <form onSubmit={handleEnable2fa} className="space-y-3 bg-slate-950 border border-slate-800 rounded-xl p-4">
                  <div className="text-xs text-slate-300">
                    1. Add this setup key manually in Google/Microsoft Authenticator (Time-based TOTP):
                  </div>
                  <div className="flex items-center justify-between gap-2 bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 font-mono text-xs text-emerald-400">
                    <span className="break-all select-all">{setupSecret}</span>
                    <button
                      type="button"
                      onClick={() => {
                        navigator.clipboard.writeText(setupSecret);
                        setCopiedSecret(true);
                        setTimeout(() => setCopiedSecret(false), 2000);
                      }}
                      className="p-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 shrink-0 cursor-pointer"
                    >
                      {copiedSecret ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                    </button>
                  </div>
                  {setupUri && (
                    <div className="text-[10px] text-slate-500 font-mono break-all">
                      URI: {setupUri}
                    </div>
                  )}
                  <div>
                    <label className="block text-xs text-slate-300 mb-1">2. Enter the 6-digit code from your app to activate:</label>
                    <input
                      type="text"
                      inputMode="numeric"
                      maxLength={6}
                      required
                      value={totpCode}
                      onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                      placeholder="123456"
                      className="w-full px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-sm tracking-widest text-slate-100 font-mono"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={mfaLoading}
                    className="w-full py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-bold font-mono cursor-pointer"
                  >
                    {mfaLoading ? 'Verifying Code...' : 'Verify & Enable 2FA'}
                  </button>
                </form>
              )}

              {totpEnabled && (
                <form onSubmit={handleDisable2fa} className="space-y-3 bg-slate-950 border border-slate-800 rounded-xl p-4">
                  <div className="text-xs text-slate-300">Enter your password to disable 2FA on this account:</div>
                  <input
                    type="password"
                    required
                    value={disablePw}
                    onChange={(e) => setDisablePw(e.target.value)}
                    placeholder="Current password"
                    className="w-full px-3 py-2 bg-slate-900 border border-slate-700 rounded-lg text-xs text-slate-100 font-mono"
                  />
                  <button
                    type="submit"
                    disabled={mfaLoading}
                    className="w-full py-2 rounded-lg bg-red-600/80 hover:bg-red-600 text-white text-xs font-bold font-mono cursor-pointer"
                  >
                    Disable 2FA
                  </button>
                </form>
              )}
            </div>
          )}

          {/* TAB 3: TEST ALERT DELIVERY */}
          {activeTab === 'alerts' && (
            <div className="space-y-4">
              <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 text-xs text-slate-300 space-y-2">
                <div className="font-bold text-slate-100">End-to-End Alert Delivery Verification</div>
                <p className="text-slate-400">
                  Sends a real test alert through the backend emergency notification pipeline (Email, Phone/SMS webhook, and OS Wake-Up Siren) so you can confirm live delivery.
                </p>
              </div>

              {alertResult && (
                <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 text-xs font-mono flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 shrink-0" />
                  <span>{alertResult}</span>
                </div>
              )}

              <button
                onClick={handleTestAlertDelivery}
                disabled={alertLoading}
                className="w-full py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-bold font-mono transition cursor-pointer flex items-center justify-center gap-2"
              >
                <BellRing className="w-4 h-4" />
                <span>{alertLoading ? 'Dispatching Test Alert...' : 'Send Live Test Alert Now'}</span>
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
