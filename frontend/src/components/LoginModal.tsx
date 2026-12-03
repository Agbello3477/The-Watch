import React, { useState } from 'react';
import {
  X,
  ShieldCheck,
  Lock,
  Mail,
  Eye,
  EyeOff,
  AlertTriangle,
  KeyRound,
  ShieldAlert,
} from 'lucide-react';
import { api } from '../services/api';
import { AuthSessionUser } from '../types/dashboard';

interface LoginModalProps {
  isOpen: boolean;
  onClose: () => void;
  onLoginSuccess: (user: AuthSessionUser) => void;
}

export const LoginModal: React.FC<LoginModalProps> = ({
  isOpen,
  onClose,
  onLoginSuccess,
}) => {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [requires2FA, setRequires2FA] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [errorCode, setErrorCode] = useState<string | null>(null);

  if (!isOpen) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!email || !password) {
      setErrorMessage('Please provide both institutional email and security password.');
      return;
    }

    setIsLoading(true);
    setErrorMessage(null);
    setErrorCode(null);

    try {
      const response = await api.login({
        email: email.trim(),
        password,
        totpCode: requires2FA && totpCode.trim() ? totpCode.trim() : undefined,
      });
      if (response.success && response.user) {
        setRequires2FA(false);
        setTotpCode('');
        onLoginSuccess(response.user);
        onClose();
      } else if (response.requires2FA) {
        setRequires2FA(true);
        setErrorMessage(response.error || 'Enter the 6-digit code from your Authenticator app.');
        setErrorCode(response.code || 'MFA_REQUIRED');
      } else {
        setErrorMessage(response.error || 'Authentication failed. Please verify your credentials.');
        setErrorCode(response.code || null);
      }
    } catch (err: any) {
      setErrorMessage(err.message || 'An unexpected network error occurred. Please try again.');
    } finally {
      setIsLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-0 sm:p-4 bg-slate-950/85 backdrop-blur-md animate-fadeIn">
      <div
        className="relative w-full h-full sm:h-auto max-w-md bg-slate-800 border-0 sm:border border-slate-700 rounded-none sm:rounded-2xl shadow-2xl overflow-hidden flex flex-col justify-center sm:block"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Top Accent Header */}
        <div className="relative px-6 pt-6 pb-4 bg-slate-900 border-b border-slate-700 flex items-center justify-between">
          <div className="flex items-center space-x-3">
            <div className="w-10 h-10 rounded-xl bg-blue-500/10 border border-blue-500/30 flex items-center justify-center">
              <ShieldCheck className="w-5 h-5 text-blue-400" />
            </div>
            <div>
              <h3 className="font-bold text-slate-100 text-base">Security Command Portal</h3>
              <p className="text-[11px] text-slate-400 font-mono">Institutional Credentials Authentication</p>
            </div>
          </div>

          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800 transition cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Form Body */}
        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          {errorMessage && (
            <div
              className={`p-3 rounded-xl text-xs flex items-start space-x-2 border ${
                errorCode === 'ACCOUNT_LOCKED'
                  ? 'bg-red-500/10 border-red-500/30 text-red-400'
                  : 'bg-yellow-500/10 border-yellow-500/30 text-yellow-400'
              }`}
            >
              {errorCode === 'ACCOUNT_LOCKED' ? (
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-red-400" />
              ) : (
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-yellow-400" />
              )}
              <div className="flex-1">
                <span className="font-semibold block">{errorMessage}</span>
                {errorCode === 'ACCOUNT_LOCKED' && (
                  <span className="text-[10px] opacity-80 mt-1 block font-mono">
                    Security Policy: Account lockout automatically releases in 15 minutes.
                  </span>
                )}
              </div>
            </div>
          )}

          {/* Email field */}
          <div className="space-y-1.5">
            <label className="block text-xs font-medium text-slate-200">
              Institutional Email Address
            </label>
            <div className="relative">
              <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-500">
                <Mail className="w-4 h-4" />
              </div>
              <input
                type="email"
                required
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="operator@noun.edu.ng"
                className="w-full pl-9 pr-3 py-2.5 bg-slate-950 border border-slate-700 rounded-xl text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-slate-600 focus:ring-1 focus:ring-slate-600 font-mono transition"
              />
            </div>
          </div>

          {/* Password field */}
          <div className="space-y-1.5">
            <label className="block text-xs font-medium text-slate-200">
              Security Password / Key
            </label>
            <div className="relative">
              <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-500">
                <Lock className="w-4 h-4" />
              </div>
              <input
                type={showPassword ? 'text' : 'password'}
                required
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
                className="w-full pl-9 pr-10 py-2.5 bg-slate-950 border border-slate-700 rounded-xl text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-slate-600 focus:ring-1 focus:ring-slate-600 font-mono transition"
              />
              <button
                type="button"
                onClick={() => setShowPassword(!showPassword)}
                className="absolute inset-y-0 right-0 pr-3 flex items-center text-slate-500 hover:text-slate-300 transition cursor-pointer"
              >
                {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>
          </div>

          {requires2FA && (
            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-emerald-400">
                Two-Factor Authenticator Code (6 Digits)
              </label>
              <div className="relative">
                <div className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-emerald-400">
                  <KeyRound className="w-4 h-4" />
                </div>
                <input
                  type="text"
                  inputMode="numeric"
                  maxLength={6}
                  required
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                  placeholder="123456"
                  className="w-full pl-9 pr-3 py-2.5 bg-slate-950 border border-emerald-500/50 rounded-xl text-sm tracking-widest text-slate-100 placeholder-slate-500 focus:outline-none focus:border-emerald-400 font-mono transition"
                />
              </div>
            </div>
          )}

          {/* Security Features Info Box */}
          <div className="p-3 rounded-xl bg-slate-950 border border-slate-700 text-[10px] text-slate-400 space-y-1 font-mono">
            <div className="flex items-center space-x-1 text-slate-200 font-semibold">
              <KeyRound className="w-3 h-3 text-blue-400" />
              <span>Enterprise SOC Access Controls</span>
            </div>
            <div>• PBKDF2 100,000 Iterations (SHA-512) Hash Encryption</div>
            <div>• Inactivity Protection: Automatic 3-Minute Session Timeout</div>
            <div>• Real-Time West Africa Time (WAT) Audit Logging</div>
          </div>

          {/* Submit button */}
          <button
            type="submit"
            disabled={isLoading}
            className="w-full py-3 rounded-xl bg-blue-600 hover:bg-blue-500 text-white border border-blue-500/40 font-bold text-xs flex items-center justify-center space-x-2 shadow-sm transition disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer"
          >
            {isLoading ? (
              <div className="w-4 h-4 border-2 border-white border-t-transparent rounded-full animate-spin" />
            ) : (
              <>
                <ShieldCheck className="w-4 h-4" />
                <span>Verify & Sign In</span>
              </>
            )}
          </button>
        </form>

        {/* Footer */}
        <div className="px-6 py-3 bg-slate-950 border-t border-slate-700 text-center text-[10px] text-slate-500 font-mono">
          Powered by: MaSha Tech Innovations
        </div>
      </div>
    </div>
  );
};
