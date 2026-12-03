import { describe, it, expect, beforeAll } from 'vitest';
import { authService } from '../src/auth/auth-service';
import { generateTotpCode } from '../src/auth/totp';
import { db } from '../src/db/database';

describe('Authentication & Security Service Tests', () => {
  beforeAll(async () => {
    await db.initialize();
  });

  it('should authenticate super admin with seeded credentials', async () => {
    const result = await authService.login({
      email: 'abdulgaffarbello3477@gmail.com',
      password: 'Agbello@3477',
      ipAddress: '127.0.0.1',
      userAgent: 'Mozilla/5.0 TestRunner',
    });

    expect(result.success).toBe(true);
    expect(result.token).toBeDefined();
    expect(result.user).toBeDefined();
    expect(result.user?.email).toBe('abdulgaffarbello3477@gmail.com');
    expect(result.user?.role).toBe('SUPER_ADMIN');
    expect(result.user?.status).toBe('ACTIVE');
    expect((result.user as any).password_hash).toBeUndefined();
    expect((result.user as any).password_salt).toBeUndefined();
  });

  it('should reject incorrect password and increment failed attempts', async () => {
    const testEmail = `sec-test-${Date.now()}@masha-tech.com`;
    const user = await authService.createUser({
      email: testEmail,
      fullName: 'Security Test User',
      password: 'TestPassword123!',
      role: 'SECURITY_ANALYST',
      organization: 'MaSha Tech Innovations',
    });

    expect(user.id).toBeDefined();

    // Attempt 1 with wrong password
    const failResult = await authService.login({
      email: testEmail,
      password: 'WrongPass123!',
      ipAddress: '102.89.23.1',
      userAgent: 'Vitest',
    });

    expect(failResult.success).toBe(false);
    expect(failResult.code).toBe('INVALID_CREDENTIALS');

    const freshUser = await db.getUserByEmail(testEmail);
    expect(freshUser?.failed_login_attempts).toBe(1);
  });

  it('should lock out account after 5 consecutive failed login attempts for 15 minutes', async () => {
    const testEmail = `lockout-${Date.now()}@masha-tech.com`;
    await authService.createUser({
      email: testEmail,
      fullName: 'Lockout Target',
      password: 'CorrectPassword@123',
      role: 'AUDITOR',
      organization: 'MaSha Tech Innovations',
    });

    // Fail 5 times
    for (let i = 1; i <= 5; i++) {
      const attempt = await authService.login({
        email: testEmail,
        password: 'BadPassword!',
        ipAddress: '197.210.64.1',
        userAgent: 'Vitest',
      });

      expect(attempt.success).toBe(false);
      if (i === 5) {
        expect(attempt.code).toBe('ACCOUNT_LOCKED');
        expect(attempt.lockedUntil).toBeDefined();
      } else {
        expect(attempt.code).toBe('INVALID_CREDENTIALS');
      }
    }

    // 6th attempt with CORRECT password should still be blocked due to active lockout
    const lockedAttempt = await authService.login({
      email: testEmail,
      password: 'CorrectPassword@123',
      ipAddress: '197.210.64.1',
      userAgent: 'Vitest',
    });

    expect(lockedAttempt.success).toBe(false);
    expect(lockedAttempt.code).toBe('ACCOUNT_LOCKED');
    expect(lockedAttempt.error).toContain('Account is temporarily locked');
  });

  it('should verify valid JWT and reject invalid/tampered tokens', () => {
    const token = authService.generateToken({
      id: 'usr_test_123',
      email: 'analyst@masha-tech.com',
      fullName: 'SOC Analyst',
      role: 'SOC_ANALYST',
      status: 'ACTIVE',
      allowedSystems: 'ALL',
    });

    expect(token).toBeDefined();
    const payload = authService.verifyToken(token);
    expect(payload).not.toBeNull();
    expect(payload?.email).toBe('analyst@masha-tech.com');
    expect(payload?.role).toBe('SOC_ANALYST');

    // Tampered token
    const tamperedToken = token.slice(0, -5) + 'xxxxx';
    const tamperedPayload = authService.verifyToken(tamperedToken);
    expect(tamperedPayload).toBeNull();
  });

  it('should revoke JWT server-side immediately on logout and reject subsequent verification', () => {
    const token = authService.generateToken({
      id: 'usr_revoke_1',
      email: 'revoke-test@masha-tech.com',
      fullName: 'Revoke Test',
      role: 'SECURITY_ANALYST',
      status: 'ACTIVE',
      allowedSystems: 'ALL',
    });

    expect(authService.verifyToken(token)).not.toBeNull();
    authService.revokeToken(token);
    expect(authService.verifyToken(token)).toBeNull();
  });

  it('should rotate password via changePassword and revoke all previous tokens', async () => {
    const email = `rotate-${Date.now()}@masha-tech.com`;
    const created = await authService.createUser({
      email,
      fullName: 'Rotate User',
      password: 'OldPassword@123',
      role: 'SECURITY_ANALYST',
      organization: 'MaSha Tech Innovations',
    });

    const loginBefore = await authService.login({
      email,
      password: 'OldPassword@123',
      ipAddress: '127.0.0.1',
      userAgent: 'Vitest',
    });
    expect(loginBefore.success).toBe(true);
    expect(loginBefore.token).toBeDefined();

    // Wrong current password should fail
    const badChange = await authService.changePassword(
      created.id,
      'WrongPassword@123',
      'NewStrongPassword@456'
    );
    expect(badChange.success).toBe(false);

    // Valid password rotation should succeed and invalidate old JWT
    const goodChange = await authService.changePassword(
      created.id,
      'OldPassword@123',
      'NewStrongPassword@456'
    );
    expect(goodChange.success).toBe(true);
    expect(authService.verifyToken(loginBefore.token!)).toBeNull();

    // New password authenticates cleanly and issues a valid fresh JWT
    const loginAfter = await authService.login({
      email,
      password: 'NewStrongPassword@456',
      ipAddress: '127.0.0.1',
      userAgent: 'Vitest',
    });
    expect(loginAfter.success).toBe(true);
    expect(authService.verifyToken(loginAfter.token!)).not.toBeNull();
  });

  it('should enforce RFC 6238 TOTP 2FA enrollment, login verification, and disablement', async () => {
    const email = `totp-${Date.now()}@masha-tech.com`;
    const created = await authService.createUser({
      email,
      fullName: '2FA Operator',
      password: 'MfaPassword@123',
      role: 'SUPER_ADMIN',
      organization: 'MaSha Tech Innovations',
    });

    const setup = await authService.setupTotp(created.id);
    expect(setup.success).toBe(true);
    expect(setup.secret).toBeDefined();
    expect(setup.otpAuthUri).toContain('otpauth://totp/');

    const validCode = generateTotpCode(setup.secret!);
    const enabled = await authService.enableTotp(created.id, validCode);
    expect(enabled.success).toBe(true);

    // Login without 2FA code should require MFA
    const missingCodeLogin = await authService.login({
      email,
      password: 'MfaPassword@123',
      ipAddress: '127.0.0.1',
      userAgent: 'Vitest',
    });
    expect(missingCodeLogin.success).toBe(false);
    expect(missingCodeLogin.code).toBe('MFA_REQUIRED');

    // Login with wrong 2FA code should be rejected
    const wrongCodeLogin = await authService.login({
      email,
      password: 'MfaPassword@123',
      totpCode: '000000',
      ipAddress: '127.0.0.1',
      userAgent: 'Vitest',
    });
    expect(wrongCodeLogin.success).toBe(false);
    expect(wrongCodeLogin.code).toBe('INVALID_MFA_CODE');

    // Login with valid 2FA code should succeed
    const goodCodeLogin = await authService.login({
      email,
      password: 'MfaPassword@123',
      totpCode: generateTotpCode(setup.secret!),
      ipAddress: '127.0.0.1',
      userAgent: 'Vitest',
    });
    expect(goodCodeLogin.success).toBe(true);
    expect(goodCodeLogin.token).toBeDefined();

    // Disabling 2FA should allow password-only login again
    const disabled = await authService.disableTotp(created.id, 'MfaPassword@123');
    expect(disabled.success).toBe(true);

    const postDisableLogin = await authService.login({
      email,
      password: 'MfaPassword@123',
      ipAddress: '127.0.0.1',
      userAgent: 'Vitest',
    });
    expect(postDisableLogin.success).toBe(true);
  });

  it('should detect live impossible-travel geo-velocity anomaly across distant IPs', async () => {
    const userId = `usr-travel-${Date.now()}`;
    // First seen in Abuja, Nigeria (known GeoIP mapping in offline/test cache or fallback)
    const firstCheck = await authService.checkLiveImpossibleTravel({
      userId,
      email: 'travel@masha-tech.com',
      role: 'SOC_ANALYST',
      ipAddress: '197.210.64.1', // Nigeria
    });
    expect(firstCheck.anomaly).toBe(false);

    // Seconds later seen in Moscow, Russia (known mock GeoIP IP 194.26.29.112 -> >5,000 km away)
    const secondCheck = await authService.checkLiveImpossibleTravel({
      userId,
      email: 'travel@masha-tech.com',
      role: 'SOC_ANALYST',
      ipAddress: '194.26.29.112',
    });
    expect(secondCheck.anomaly).toBe(true);
    expect((secondCheck.distanceKm || 0)).toBeGreaterThan(1500);
    expect((secondCheck.velocityKmh || 0)).toBeGreaterThan(1000);
  });
});
