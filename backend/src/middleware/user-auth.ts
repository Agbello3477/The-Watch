import { Request, Response, NextFunction } from 'express';
import { authService, AuthSessionUser } from '../auth/auth-service';
import { db } from '../db/database';

export interface AuthenticatedUserRequest extends Request {
  user?: AuthSessionUser;
  authToken?: string;
}

function extractBearerOrQueryToken(req: Request): string | null {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    return authHeader.substring(7).trim();
  }
  if (typeof req.query.token === 'string' && req.query.token.trim()) {
    return req.query.token.trim();
  }
  return null;
}

/**
 * Validates JWT bearer token (or ?token= for SSE/file downloads), verifies server-side revocation,
 * checks live Zero-Trust Impossible-Travel velocity, and attaches req.user.
 */
export async function authenticateUser(req: AuthenticatedUserRequest, res: Response, next: NextFunction): Promise<void> {
  const token = extractBearerOrQueryToken(req);

  if (!token) {
    res.status(401).json({
      error: 'UNAUTHORIZED_SESSION',
      message: 'Access denied: Authentication token required.',
    });
    return;
  }

  const payload = authService.verifyToken(token);

  if (!payload) {
    res.status(401).json({
      error: 'INVALID_OR_EXPIRED_TOKEN',
      message: 'Your session has expired, been revoked, or is invalid. Please sign in again.',
    });
    return;
  }

  // Look up user to verify active status
  const user = await db.getUserById(payload.sub);
  if (!user || user.status === 'SUSPENDED') {
    res.status(403).json({
      error: 'ACCOUNT_INACTIVE',
      message: 'User account is not found or has been suspended.',
    });
    return;
  }

  // Live Zero-Trust Impossible-Travel velocity guard (non-blocking for loopback / whitelisted local dev)
  const clientIp = ((req.headers['x-forwarded-for'] as string) || req.socket?.remoteAddress || '127.0.0.1')
    .split(',')[0]
    .trim();
  const geoCheck = await authService.checkLiveImpossibleTravel({
    userId: user.id,
    email: user.email,
    role: user.role,
    ipAddress: clientIp,
  });

  if (geoCheck.anomaly && user.role !== 'SUPER_ADMIN') {
    authService.revokeToken(token);
    res.status(401).json({
      error: 'ZERO_TRUST_IMPOSSIBLE_TRAVEL_REVOKED',
      message: `Session revoked: Impossible travel detected (${geoCheck.distanceKm} km at ${geoCheck.velocityKmh} km/h). Please re-authenticate.`,
    });
    return;
  }

  req.authToken = token;
  req.user = {
    id: user.id,
    email: user.email,
    fullName: user.full_name,
    role: user.role,
    status: user.status,
    allowedSystems: user.allowed_systems || 'ALL',
    lastLoginAt: user.last_login_at || undefined,
    lastLoginIp: user.last_login_ip || undefined,
    totpEnabled: Boolean(user.totp_enabled),
  };

  next();
}

/**
 * Dual-authentication guard for cross-system endpoints (e.g. POST /api/v1/soc/file-scan,
 * GET /api/v1/soc/blocklist/active-ips, GET /api/v1/soc/blocklist/check/:ip):
 * Accepts EITHER a valid tenant X-Telemetry-Key (from NOUN-HRMS) OR a valid SOC User Bearer JWT.
 */
export async function authenticateTenantOrUser(
  req: AuthenticatedUserRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  const apiKey = (req.headers['x-telemetry-key'] as string) || (req.query.apiKey as string);
  if (apiKey) {
    const tenant = await db.getTenantByApiKey(apiKey.trim());
    if (tenant) {
      (req as any).tenant = {
        systemId: tenant.system_id || tenant.systemId,
        name: tenant.name,
        apiKey: tenant.api_key || tenant.apiKey,
      };
      return next();
    }
    res.status(403).json({
      error: 'INVALID_TELEMETRY_KEY',
      message: 'Provided X-Telemetry-Key is invalid or deactivated.',
    });
    return;
  }

  return authenticateUser(req, res, next);
}

/**
 * Ensures authenticated user has SUPER_ADMIN role
 */
export function requireSuperAdmin(req: AuthenticatedUserRequest, res: Response, next: NextFunction): void {
  if (!req.user || req.user.role !== 'SUPER_ADMIN') {
    res.status(403).json({
      error: 'FORBIDDEN_SUPER_ADMIN_ONLY',
      message: 'Access denied: This action requires Super Administrator privileges.',
    });
    return;
  }
  next();
}
