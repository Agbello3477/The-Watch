import { Router, Request, Response } from 'express';
import { authService } from '../auth/auth-service';
import { authenticateUser, AuthenticatedUserRequest } from '../middleware/user-auth';
import { db, UserAuditLog, getWATFormattedDate } from '../db/database';
import { geoIPService } from '../threat/geoip-service';
import { realtimeAlertHub } from '../alerts/realtime-alert-hub';
import { socEngine } from '../soc/soc-engine';

export const authRouter = Router();

/**
 * Enterprise Secure Login
 * Rate limited, brute-force protected, optional TOTP 2FA, audited in WAT
 */
authRouter.post('/login', async (req: Request, res: Response) => {
  const { email, password, totpCode } = req.body;
  const ipAddress = (req.headers['x-forwarded-for'] as string || req.socket.remoteAddress || '127.0.0.1').split(',')[0].trim();
  const userAgent = req.headers['user-agent'] || 'Unknown Client';

  if (!email || !password) {
    res.status(400).json({
      error: 'MISSING_CREDENTIALS',
      message: 'Email address and password are required.',
    });
    return;
  }

  const result = await authService.login({
    email,
    password,
    ipAddress,
    userAgent,
    totpCode: totpCode ? String(totpCode) : undefined,
  });

  if (!result.success) {
    const statusCode =
      result.code === 'MFA_REQUIRED'
        ? 200
        : result.code === 'ACCOUNT_LOCKED'
        ? 423
        : result.code === 'ACCOUNT_SUSPENDED' || result.code === 'IP_QUARANTINED'
        ? 403
        : 401;
    res.status(statusCode).json(result);
    return;
  }

  res.json(result);
});

/**
 * Get current session profile
 */
authRouter.get('/me', authenticateUser, (req: AuthenticatedUserRequest, res: Response) => {
  const ipAddress = (req.headers['x-forwarded-for'] as string || req.socket.remoteAddress || '127.0.0.1').split(',')[0].trim();
  if (socEngine.isIpBlocked(ipAddress) && req.user?.role !== 'SUPER_ADMIN') {
    socEngine.recordBlockedRequest(ipAddress);
    res.status(403).json({
      error: 'IP_QUARANTINED_BY_THE_WATCH_SOC',
      code: 'IP_QUARANTINED',
      message: `ACCESS PERMANENTLY DENIED: Your IP address (${ipAddress}) is blocked across both The Watch and NOUN-HRMS. Only The Watch Super Admin can unlock this IP address.`,
      ip: ipAddress,
      sessionValid: false,
      timestampWat: getWATFormattedDate(),
    });
    return;
  }
  res.json({
    user: req.user,
    sessionValid: true,
    timestampWat: getWATFormattedDate(),
  });
});

/**
 * Secure Logout: Immediately revokes JWT server-side (jti blacklist) & logs WAT audit event
 */
authRouter.post('/logout', authenticateUser, async (req: AuthenticatedUserRequest, res: Response) => {
  const user = req.user!;
  if (req.authToken) {
    authService.revokeToken(req.authToken);
  }

  const ipAddress = (req.headers['x-forwarded-for'] as string || req.socket.remoteAddress || '127.0.0.1').split(',')[0].trim();
  const geo = await geoIPService.resolve(ipAddress);
  const location = `${geo.city}, ${geo.country}${geo.asn ? ` (${geo.asn})` : ''}`;

  const auditLog: UserAuditLog = {
    id: `ual-logout-${Date.now()}-${Math.random().toString(36).substr(2, 4)}`,
    user_id: user.id,
    email: user.email,
    full_name: user.fullName || user.email,
    role: user.role,
    action: 'LOGOUT',
    ip_address: ipAddress,
    location,
    geo_city: geo.city,
    geo_country: geo.country,
    user_agent: req.headers['user-agent'],
    status: 'SUCCESS',
    details: `User signed out and JWT token was revoked server-side from ${location}`,
    created_at_wat: getWATFormattedDate(),
  };

  await db.saveUserAuditLog(auditLog);
  realtimeAlertHub.broadcastAuditLog(auditLog);

  res.json({
    success: true,
    tokenRevoked: true,
    message: 'Session successfully terminated and JWT token revoked.',
  });
});

/**
 * Self-Service Password Change (invalidates all previous tokens)
 */
authRouter.post('/change-password', authenticateUser, async (req: AuthenticatedUserRequest, res: Response) => {
  const user = req.user!;
  const { currentPassword, newPassword } = req.body || {};

  if (!currentPassword || !newPassword) {
    res.status(400).json({ success: false, error: 'Current password and new password are required.' });
    return;
  }

  const result = await authService.changePassword(user.id, String(currentPassword), String(newPassword));
  if (!result.success) {
    res.status(400).json(result);
    return;
  }

  res.json(result);
});

/**
 * TOTP 2FA (Google / Microsoft Authenticator) Management
 */
authRouter.get('/2fa/status', authenticateUser, async (req: AuthenticatedUserRequest, res: Response) => {
  const user = await db.getUserById(req.user!.id);
  res.json({
    enabled: Boolean(user?.totp_enabled),
    email: req.user!.email,
  });
});

authRouter.post('/2fa/setup', authenticateUser, async (req: AuthenticatedUserRequest, res: Response) => {
  const result = await authService.setupTotp(req.user!.id);
  if (!result.success) {
    res.status(400).json(result);
    return;
  }
  res.json(result);
});

authRouter.post('/2fa/enable', authenticateUser, async (req: AuthenticatedUserRequest, res: Response) => {
  const { code } = req.body || {};
  if (!code) {
    res.status(400).json({ success: false, error: '6-digit Authenticator code is required.' });
    return;
  }
  const result = await authService.enableTotp(req.user!.id, String(code));
  if (!result.success) {
    res.status(400).json(result);
    return;
  }
  res.json(result);
});

authRouter.post('/2fa/disable', authenticateUser, async (req: AuthenticatedUserRequest, res: Response) => {
  const { password } = req.body || {};
  if (!password) {
    res.status(400).json({ success: false, error: 'Password confirmation is required to disable 2FA.' });
    return;
  }
  const result = await authService.disableTotp(req.user!.id, String(password));
  if (!result.success) {
    res.status(400).json(result);
    return;
  }
  res.json(result);
});
