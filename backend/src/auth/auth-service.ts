import crypto from 'crypto';
import { db, User, UserAuditLog, hashPassword, getWATFormattedDate } from '../db/database';
import { CONFIG } from '../config';
import { geoIPService } from '../threat/geoip-service';
import { ddosDetector } from '../threat/ddos-detector';
import { realtimeAlertHub } from '../alerts/realtime-alert-hub';
import { socEngine } from '../soc/soc-engine';
import { zeroTrustDeceptionEngine } from '../soc/zero-trust-deception-engine';
import { generateBase32Secret, verifyTotpCode, buildOtpAuthUri } from './totp';

export interface AuthSessionUser {
  id: string;
  email: string;
  fullName: string;
  role: 'SUPER_ADMIN' | 'SOC_ANALYST' | 'SECURITY_OPERATOR' | 'AUDITOR';
  status: 'ACTIVE' | 'SUSPENDED';
  allowedSystems: string;
  lastLoginAt?: string;
  lastLoginIp?: string;
  totpEnabled?: boolean;
}

export interface LoginResult {
  success: boolean;
  token?: string;
  user?: AuthSessionUser;
  error?: string;
  code?:
    | 'INVALID_CREDENTIALS'
    | 'ACCOUNT_LOCKED'
    | 'ACCOUNT_SUSPENDED'
    | 'RATE_LIMITED'
    | 'IP_QUARANTINED'
    | 'MFA_REQUIRED'
    | 'INVALID_MFA_CODE';
  requires2FA?: boolean;
  lockedUntil?: string;
}

export class AuthService {
  private readonly MAX_FAILED_ATTEMPTS = 5;
  private readonly LOCKOUT_DURATION_MS = 15 * 60 * 1000; // 15 minutes
  // Server-side JWT revocation blacklist (jti -> expiryUnixSec) + per-user min valid iat
  private revokedJtis: Map<string, number> = new Map();
  private userTokensInvalidBefore: Map<string, number> = new Map();
  // Live geo-velocity tracker for Zero-Trust Impossible-Travel enforcement
  private lastUserGeo: Map<string, { ip: string; lat: number; lng: number; location: string; ts: number }> = new Map();

  /**
   * Timing-safe verification of plaintext password against stored PBKDF2 hash & salt
   */
  public verifyPassword(password: string, hash: string, salt: string): boolean {
    try {
      const calculatedHash = crypto
        .pbkdf2Sync(password, salt, 100000, 64, 'sha512')
        .toString('hex');
      
      const storedBuf = Buffer.from(hash, 'hex');
      const calcBuf = Buffer.from(calculatedHash, 'hex');

      if (storedBuf.length !== calcBuf.length) return false;
      return crypto.timingSafeEqual(storedBuf, calcBuf);
    } catch {
      return false;
    }
  }

  /**
   * Authenticates user, enforces lockout & rate-limiting, and logs security audit trail
   */
  public async login(data: {
    email: string;
    password: string;
    ipAddress: string;
    userAgent?: string;
    totpCode?: string;
  }): Promise<LoginResult> {
    const { email, password, ipAddress, userAgent, totpCode } = data;
    const cleanEmail = (email || '').toLowerCase().trim();

    // 1. Resolve GeoIP for location-aware audit logging
    const geo = await geoIPService.resolve(ipAddress);
    const locationStr = `${geo.city}, ${geo.country} (${geo.asn})`;

    // 2. Fetch user
    const user = await db.getUserByEmail(cleanEmail);

    // 2b. Enforce Permanent SOC IP Blocklist:
    // Any IP that is blocked cannot log in or access The Watch or NOUN-HRMS unless authenticating as SUPER_ADMIN
    const blockEntry = socEngine.getBlockEntry(ipAddress);
    const hasActiveAccountLockout =
      Boolean(user?.locked_until && Date.now() < new Date(user.locked_until).getTime()) &&
      blockEntry?.blockedBy === 'The Watch Active Brute-Force Guard';

    if (socEngine.isIpBlocked(ipAddress) && (!user || user.role !== 'SUPER_ADMIN') && !hasActiveAccountLockout) {
      socEngine.recordBlockedRequest(ipAddress);
      const blockedAuditLog: UserAuditLog = {
        id: `ual-ipblk-${Date.now()}-${Math.random().toString(36).substr(2, 4)}`,
        user_id: user?.id,
        email: cleanEmail,
        full_name: user?.full_name || 'Quarantined Client',
        role: user?.role || 'BLOCKED_IP',
        action: 'LOGIN_FAILED',
        ip_address: ipAddress,
        location: locationStr,
        geo_city: geo.city,
        geo_country: geo.country,
        user_agent: userAgent,
        status: 'BLOCKED',
        details: `Blocked IP (${ipAddress}) denied authentication across The Watch and NOUN-HRMS — Super Admin unlock required`,
        created_at_wat: getWATFormattedDate(),
      };
      await db.saveUserAuditLog(blockedAuditLog);
      realtimeAlertHub.broadcastAuditLog(blockedAuditLog);

      return {
        success: false,
        error: `ACCESS PERMANENTLY DENIED: Your IP address (${ipAddress}) is blocked across both The Watch and NOUN-HRMS. Only The Watch Super Admin can unlock this IP address.`,
        code: 'IP_QUARANTINED',
      };
    }

    if (!user) {
      // Record failed attempt audit log
      const auditLog: UserAuditLog = {
        id: `ual-fail-${Date.now()}-${Math.random().toString(36).substr(2, 4)}`,
        email: cleanEmail,
        full_name: 'Unregistered User',
        role: 'GUEST',
        action: 'LOGIN_FAILED',
        ip_address: ipAddress,
        location: locationStr,
        geo_city: geo.city,
        geo_country: geo.country,
        user_agent: userAgent,
        status: 'FAILED',
        details: `Login attempt for non-existent user from ${locationStr}`,
        created_at_wat: getWATFormattedDate(),
      };
      await db.saveUserAuditLog(auditLog);
      realtimeAlertHub.broadcastAuditLog(auditLog);

      // Broadcast real-time Intrusion Threat Alert for unauthorized login probe
      const unknownUserIncident = {
        id: `inc-intrusion-${Date.now()}-${Math.random().toString(36).substr(2, 4)}`,
        system_id: 'THE-WATCH-SOC',
        incident_type: 'UNAUTHORIZED_INTRUSION_ATTEMPT',
        threat_classification: `Unauthorized Account Probe (${cleanEmail})`,
        severity: 'HIGH' as const,
        offending_ip: ipAddress,
        geo_country: geo.country,
        geo_region: geo.region,
        geo_city: geo.city,
        geo_lat: geo.latitude,
        geo_lng: geo.longitude,
        asn: geo.asn,
        isp: geo.isp,
        is_proxy_or_vpn: geo.isProxyOrVpn,
        target_endpoint: '/api/v1/auth/login',
        http_method: 'POST',
        captured_payload: `Attempted login with non-existent account "${cleanEmail}" | UA: ${userAgent || 'Unknown'}`,
        status: 'UNRESOLVED' as const,
        mitigation_blueprint: `iptables -I INPUT -s ${ipAddress} -j DROP`,
        remediation_summary: `Unauthorized login attempt targeting unregistered account ${cleanEmail} from ${locationStr}.`,
        created_at_wat: getWATFormattedDate(),
      };
      await db.saveIncident(unknownUserIncident);
      realtimeAlertHub.broadcastThreat(unknownUserIncident);

      // Track 401 failure against DDoS & Credential stuffing detector
      await ddosDetector.trackAndInspect({
        clientIp: ipAddress,
        path: '/api/v1/auth/login',
        statusCode: 401,
      });

      return {
        success: false,
        error: 'Invalid email address or password.',
        code: 'INVALID_CREDENTIALS',
      };
    }

    // 3. Check Account Suspension
    if (user.status === 'SUSPENDED') {
      const auditLog: UserAuditLog = {
        id: `ual-susp-${Date.now()}-${Math.random().toString(36).substr(2, 4)}`,
        user_id: user.id,
        email: user.email,
        full_name: user.full_name,
        role: user.role,
        action: 'LOGIN_FAILED',
        ip_address: ipAddress,
        location: locationStr,
        geo_city: geo.city,
        geo_country: geo.country,
        user_agent: userAgent,
        status: 'BLOCKED',
        details: `Suspended account access denied from ${locationStr}`,
        created_at_wat: getWATFormattedDate(),
      };
      await db.saveUserAuditLog(auditLog);
      realtimeAlertHub.broadcastAuditLog(auditLog);

      return {
        success: false,
        error: 'Your account has been suspended by the Security Administrator. Please contact IT Security.',
        code: 'ACCOUNT_SUSPENDED',
      };
    }

    // 4. Check Account Lockout
    if (user.locked_until) {
      const lockExpiry = new Date(user.locked_until).getTime();
      if (Date.now() < lockExpiry) {
        const minutesLeft = Math.ceil((lockExpiry - Date.now()) / 60000);

        const auditLog: UserAuditLog = {
          id: `ual-lock-${Date.now()}-${Math.random().toString(36).substr(2, 4)}`,
          user_id: user.id,
          email: user.email,
          full_name: user.full_name,
          role: user.role,
          action: 'LOGIN_FAILED',
          ip_address: ipAddress,
          location: locationStr,
          geo_city: geo.city,
          geo_country: geo.country,
          user_agent: userAgent,
          status: 'BLOCKED',
          details: `Login blocked: account locked for ${minutesLeft} more minutes from ${locationStr}`,
          created_at_wat: getWATFormattedDate(),
        };
        await db.saveUserAuditLog(auditLog);
        realtimeAlertHub.broadcastAuditLog(auditLog);

        return {
          success: false,
          error: `Account is temporarily locked due to excessive failed attempts. Please try again in ${minutesLeft} minutes.`,
          code: 'ACCOUNT_LOCKED',
          lockedUntil: user.locked_until,
        };
      }
    }

    // 5. Verify Password
    const isValid = this.verifyPassword(password, user.password_hash, user.salt);

    if (!isValid) {
      const newAttempts = (user.failed_login_attempts || 0) + 1;
      let lockUntil: string | undefined = undefined;

      if (newAttempts >= this.MAX_FAILED_ATTEMPTS) {
        lockUntil = new Date(Date.now() + this.LOCKOUT_DURATION_MS).toISOString();
      }

      await db.incrementFailedLoginAttempts(cleanEmail, lockUntil);

      const auditLog: UserAuditLog = {
        id: `ual-badpass-${Date.now()}-${Math.random().toString(36).substr(2, 4)}`,
        user_id: user.id,
        email: user.email,
        full_name: user.full_name,
        role: user.role,
        action: 'LOGIN_FAILED',
        ip_address: ipAddress,
        location: locationStr,
        geo_city: geo.city,
        geo_country: geo.country,
        user_agent: userAgent,
        status: 'FAILED',
        details: lockUntil
          ? `Account locked: exceeded ${this.MAX_FAILED_ATTEMPTS} failed attempts from ${locationStr}`
          : `Failed password attempt (${newAttempts}/${this.MAX_FAILED_ATTEMPTS}) from ${locationStr}`,
        created_at_wat: getWATFormattedDate(),
      };
      await db.saveUserAuditLog(auditLog);
      realtimeAlertHub.broadcastAuditLog(auditLog);

      const badPassIncident = {
        id: `inc-bruteforce-${Date.now()}-${Math.random().toString(36).substr(2, 4)}`,
        system_id: 'THE-WATCH-SOC',
        incident_type: lockUntil ? 'BRUTE_FORCE_LOCKOUT' : 'INTRUSION_ATTEMPT',
        threat_classification: lockUntil
          ? `Brute-Force Intrusion Lockout on ${user.email}`
          : `Failed Authentication Intrusion Attempt (${newAttempts}/${this.MAX_FAILED_ATTEMPTS})`,
        severity: (lockUntil || newAttempts >= 2 ? 'CRITICAL' : 'HIGH') as 'CRITICAL' | 'HIGH',
        offending_ip: ipAddress,
        geo_country: geo.country,
        geo_region: geo.region,
        geo_city: geo.city,
        geo_lat: geo.latitude,
        geo_lng: geo.longitude,
        asn: geo.asn,
        isp: geo.isp,
        is_proxy_or_vpn: geo.isProxyOrVpn,
        target_endpoint: '/api/v1/auth/login',
        http_method: 'POST',
        captured_payload: `Failed password attempt #${newAttempts} targeting "${user.email}" (${user.role}) | UA: ${userAgent || 'Unknown'}`,
        status: 'UNRESOLVED' as const,
        mitigation_blueprint: `iptables -I INPUT -s ${ipAddress} -j DROP`,
        remediation_summary: `Failed credential verification (#${newAttempts}) targeting ${user.email} from ${locationStr}.`,
        created_at_wat: getWATFormattedDate(),
      };
      await db.saveIncident(badPassIncident);
      realtimeAlertHub.broadcastThreat(badPassIncident);

      // Track credential stuffing trigger
      await ddosDetector.trackAndInspect({
        clientIp: ipAddress,
        path: '/api/v1/auth/login',
        statusCode: 401,
      });

      if (socEngine.isIpBlocked(ipAddress)) {
        socEngine.recordBlockedRequest(ipAddress);
        return {
          success: false,
          error: `ACCESS PERMANENTLY DENIED: Your IP address (${ipAddress}) is blocked across both The Watch and NOUN-HRMS. Only The Watch Super Admin can unlock this IP address.`,
          code: 'IP_QUARANTINED',
        };
      }

      if (lockUntil && user.role !== 'SUPER_ADMIN') {
        socEngine.blockIp({
          ip: ipAddress,
          reason: `Brute-Force Intrusion Lockout on ${user.email} (${this.MAX_FAILED_ATTEMPTS} failed attempts)`,
          threatClassification: 'Brute-Force Credential Stuffing Lockout',
          systemId: 'NOUN-HRMS & THE-WATCH-SOC',
          blockedBy: 'The Watch Active Brute-Force Guard',
        });
      }

      if (lockUntil) {
        return {
          success: false,
          error: `Account has been locked for 15 minutes after ${this.MAX_FAILED_ATTEMPTS} failed attempts.`,
          code: 'ACCOUNT_LOCKED',
          lockedUntil: lockUntil,
        };
      }

      return {
        success: false,
        error: `Invalid email address or password. (${this.MAX_FAILED_ATTEMPTS - newAttempts} attempts remaining before lockout)`,
        code: 'INVALID_CREDENTIALS',
      };
    }

    // 5b. Verify Optional TOTP 2FA if enabled on this account
    if (user.totp_enabled && user.totp_secret) {
      if (!totpCode) {
        return {
          success: false,
          requires2FA: true,
          code: 'MFA_REQUIRED',
          error: 'Two-Factor Authentication (6-digit Authenticator code) is required.',
        };
      }
      if (!verifyTotpCode(user.totp_secret, totpCode)) {
        return {
          success: false,
          requires2FA: true,
          code: 'INVALID_MFA_CODE',
          error: 'Invalid or expired 6-digit Authenticator code. Please try again.',
        };
      }
    }

    // 6. Successful Login: Update metrics & issue bound JWT token
    await db.updateUserLoginMetrics(user.id, ipAddress);

    const sessionUser: AuthSessionUser = {
      id: user.id,
      email: user.email,
      fullName: user.full_name,
      role: user.role,
      status: user.status,
      allowedSystems: user.allowed_systems || 'ALL',
      lastLoginAt: new Date().toISOString(),
      lastLoginIp: ipAddress,
      totpEnabled: Boolean(user.totp_enabled),
    };

    const token = this.generateToken(sessionUser, 24, { ipAddress, userAgent });
    this.lastUserGeo.set(user.id, {
      ip: ipAddress,
      lat: geo.latitude,
      lng: geo.longitude,
      location: `${geo.city}, ${geo.country}`,
      ts: Date.now(),
    });

    const auditLog: UserAuditLog = {
      id: `ual-ok-${Date.now()}-${Math.random().toString(36).substr(2, 4)}`,
      user_id: user.id,
      email: user.email,
      full_name: user.full_name,
      role: user.role,
      action: 'LOGIN_SUCCESS',
      ip_address: ipAddress,
      location: locationStr,
      geo_city: geo.city,
      geo_country: geo.country,
      user_agent: userAgent,
      status: 'SUCCESS',
      details: `Successful authenticated session started from ${locationStr}`,
      created_at_wat: getWATFormattedDate(),
    };
    await db.saveUserAuditLog(auditLog);
    realtimeAlertHub.broadcastAuditLog(auditLog);

    return {
      success: true,
      token,
      user: sessionUser,
    };
  }

  /**
   * Generates a cryptographically signed HMAC-SHA256 JWT token with unique jti & session fingerprint binding
   */
  public generateToken(
    user: AuthSessionUser,
    expiresInHours: number = 24,
    binding?: { ipAddress?: string; userAgent?: string }
  ): string {
    const header = {
      alg: 'HS256',
      typ: 'JWT',
    };

    const jti = typeof crypto.randomUUID === 'function'
      ? crypto.randomUUID()
      : `${Date.now()}-${crypto.randomBytes(8).toString('hex')}`;
    const uaHash = binding?.userAgent
      ? crypto.createHash('sha256').update(binding.userAgent).digest('hex').slice(0, 16)
      : undefined;

    const nowMs = Date.now();
    const minValidMs = this.userTokensInvalidBefore.get(user.id) || 0;
    const iatMs = Math.max(nowMs, minValidMs + 1);
    const iatSec = Math.floor(iatMs / 1000);

    const payload = {
      jti,
      sub: user.id,
      email: user.email,
      name: user.fullName,
      role: user.role,
      allowedSystems: user.allowedSystems,
      uaHash,
      iat: iatSec,
      iatMs,
      exp: iatSec + expiresInHours * 3600,
    };

    const base64Header = Buffer.from(JSON.stringify(header)).toString('base64url');
    const base64Payload = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const signature = crypto
      .createHmac('sha256', CONFIG.HMAC_SECRET)
      .update(`${base64Header}.${base64Payload}`)
      .digest('base64url');

    return `${base64Header}.${base64Payload}.${signature}`;
  }

  /**
   * Immediately revokes a single JWT token server-side (used on logout, timeout, or hijack)
   */
  public revokeToken(token: string): boolean {
    const decoded = this.verifyToken(token);
    if (!decoded) return false;
    if (decoded.jti) {
      this.revokedJtis.set(String(decoded.jti), decoded.exp || Math.floor(Date.now() / 1000) + 86400);
    }
    this.pruneExpiredRevocations();
    return true;
  }

  /**
   * Invalidates all previously issued tokens for a user (e.g. after password change or compromise)
   */
  public revokeAllUserTokens(userId: string): void {
    this.userTokensInvalidBefore.set(userId, Date.now());
  }

  private pruneExpiredRevocations(): void {
    const now = Math.floor(Date.now() / 1000);
    for (const [jti, exp] of this.revokedJtis.entries()) {
      if (exp < now) this.revokedJtis.delete(jti);
    }
  }

  /**
   * Live Zero-Trust Impossible-Travel velocity check on active sessions
   */
  public async checkLiveImpossibleTravel(params: {
    userId: string;
    email: string;
    role: string;
    ipAddress: string;
  }): Promise<{ anomaly: boolean; velocityKmh?: number; distanceKm?: number }> {
    const { userId, email, role, ipAddress } = params;
    if (!ipAddress || ipAddress === '127.0.0.1' || ipAddress === '::1' || ipAddress === '::ffff:127.0.0.1') {
      return { anomaly: false };
    }

    const prev = this.lastUserGeo.get(userId);
    const geo = await geoIPService.resolve(ipAddress);
    const now = Date.now();

    if (prev && prev.ip !== ipAddress) {
      const distanceKm = zeroTrustDeceptionEngine.calculateHaversineKm(
        prev.lat,
        prev.lng,
        geo.latitude,
        geo.longitude
      );
      const deltaMinutes = Math.max(0.5, (now - prev.ts) / 60000);
      const velocityKmh = Math.round((distanceKm / deltaMinutes) * 60);

      // Impossible physical travel (> 1500 km at > 1000 km/h across distinct countries/regions)
      if (distanceKm > 1500 && velocityKmh > 1000) {
        zeroTrustDeceptionEngine.recordZeroTrustAnomaly({
          accountEmail: email,
          role,
          systemId: 'THE-WATCH-SOC',
          anomalyType: 'IMPOSSIBLE_TRAVEL_GEO_VELOCITY',
          originIp: prev.ip,
          originLocation: prev.location,
          originLat: prev.lat,
          originLng: prev.lng,
          anomalyIp: ipAddress,
          anomalyLocation: `${geo.city}, ${geo.country}`,
          anomalyLat: geo.latitude,
          anomalyLng: geo.longitude,
          timeDeltaMinutes: Math.max(1, Math.round(deltaMinutes)),
        });
        return { anomaly: true, velocityKmh, distanceKm };
      }
    }

    this.lastUserGeo.set(userId, {
      ip: ipAddress,
      lat: geo.latitude,
      lng: geo.longitude,
      location: `${geo.city}, ${geo.country}`,
      ts: now,
    });
    return { anomaly: false };
  }

  /**
   * Self-service password change (verifies current password, enforces strength, revokes old tokens)
   */
  public async changePassword(
    userId: string,
    currentPassword: string,
    newPassword: string
  ): Promise<{ success: boolean; error?: string; message?: string }> {
    const user = await db.getUserById(userId);
    if (!user) return { success: false, error: 'User account not found.' };

    if (!this.verifyPassword(currentPassword, user.password_hash, user.salt)) {
      return { success: false, error: 'Current password is incorrect.' };
    }

    if (!newPassword || newPassword.length < 10) {
      return { success: false, error: 'New password must be at least 10 characters long.' };
    }

    const { hash, salt } = hashPassword(newPassword);
    await db.updateUserPassword(user.id, hash, salt);
    this.revokeAllUserTokens(user.id);
    return { success: true, message: 'Password updated successfully. Please sign in with your new password.' };
  }

  /**
   * TOTP 2FA (Google / Microsoft Authenticator) Lifecycle
   */
  public async setupTotp(userId: string): Promise<{ success: boolean; secret?: string; otpAuthUri?: string; error?: string }> {
    const user = await db.getUserById(userId);
    if (!user) return { success: false, error: 'User not found.' };
    const secret = generateBase32Secret(20);
    await db.updateUserTotp(user.id, secret, false);
    return {
      success: true,
      secret,
      otpAuthUri: buildOtpAuthUri(user.email, secret, 'THE WATCH SOC'),
    };
  }

  public async enableTotp(userId: string, code: string): Promise<{ success: boolean; message?: string; error?: string }> {
    const user = await db.getUserById(userId);
    if (!user || !user.totp_secret) {
      return { success: false, error: 'Run 2FA setup first before verifying a code.' };
    }
    if (!verifyTotpCode(user.totp_secret, code)) {
      return { success: false, error: 'Invalid 6-digit Authenticator code. Check device clock and try again.' };
    }
    await db.updateUserTotp(user.id, user.totp_secret, true);
    return { success: true, message: 'Two-Factor Authentication (TOTP 2FA) is now ENABLED on your account.' };
  }

  public async disableTotp(userId: string, password: string): Promise<{ success: boolean; message?: string; error?: string }> {
    const user = await db.getUserById(userId);
    if (!user) return { success: false, error: 'User not found.' };
    if (!this.verifyPassword(password, user.password_hash, user.salt)) {
      return { success: false, error: 'Incorrect password.' };
    }
    await db.updateUserTotp(user.id, null, false);
    return { success: true, message: 'Two-Factor Authentication has been disabled.' };
  }

  /**
   * Verifies and decodes HMAC-SHA256 JWT token, rejecting revoked tokens
   */
  public verifyToken(token: string): any | null {
    try {
      const parts = token.split('.');
      if (parts.length !== 3) return null;

      const [headerB64, payloadB64, signature] = parts;
      const expectedSig = crypto
        .createHmac('sha256', CONFIG.HMAC_SECRET)
        .update(`${headerB64}.${payloadB64}`)
        .digest('base64url');

      const sigBuf = Buffer.from(signature);
      const expBuf = Buffer.from(expectedSig);

      if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
        return null;
      }

      const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf-8'));
      const nowSec = Math.floor(Date.now() / 1000);
      if (payload.exp && payload.exp < nowSec) {
        return null; // Expired token
      }
      if (payload.jti && this.revokedJtis.has(String(payload.jti))) {
        return null; // Explicitly revoked (logged out / hijacked)
      }
      if (payload.sub && this.userTokensInvalidBefore.has(payload.sub)) {
        const minIatMs = this.userTokensInvalidBefore.get(payload.sub)!;
        const tokenIatMs = typeof payload.iatMs === 'number' ? payload.iatMs : (payload.iat || 0) * 1000;
        if (tokenIatMs <= minIatMs) {
          return null; // Invalidated by password change
        }
      }

      return payload;
    } catch {
      return null;
    }
  }

  /**
   * Helper method to programmatically create and save a new user
   */
  public async createUser(data: {
    email: string;
    fullName: string;
    password: string;
    role?: 'SUPER_ADMIN' | 'SOC_ANALYST' | 'SECURITY_OPERATOR' | 'AUDITOR';
    allowedSystems?: string;
    organization?: string;
    createdBy?: string;
  }): Promise<User> {
    const cleanEmail = (data.email || '').toLowerCase().trim();
    const { hash, salt } = hashPassword(data.password);

    const newUser: User = {
      id: `usr-${Date.now()}-${Math.random().toString(36).substr(2, 6)}`,
      email: cleanEmail,
      password_hash: hash,
      salt,
      full_name: data.fullName.trim(),
      role: data.role || 'SOC_ANALYST',
      status: 'ACTIVE',
      allowed_systems: data.allowedSystems || 'ALL',
      failed_login_attempts: 0,
      created_by: data.createdBy || 'SUPER_ADMIN',
      created_at: new Date().toISOString(),
    };

    await db.saveUser(newUser);
    return newUser;
  }
}

export const authService = new AuthService();
