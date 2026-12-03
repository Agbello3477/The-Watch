import { Pool } from 'pg';
import { CONFIG, REGISTERED_TENANTS, DEFAULT_PROBES } from '../config';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';

export interface User {
  id: string;
  email: string;
  password_hash: string;
  salt: string;
  full_name: string;
  role: 'SUPER_ADMIN' | 'SOC_ANALYST' | 'SECURITY_OPERATOR' | 'AUDITOR';
  status: 'ACTIVE' | 'SUSPENDED';
  allowed_systems: string; // 'ALL' or comma-separated systemIds
  failed_login_attempts: number;
  locked_until?: string | null;
  last_login_at?: string | null;
  last_login_ip?: string | null;
  totp_secret?: string | null;
  totp_enabled?: boolean;
  created_by?: string;
  created_at?: string;
}

export interface UserAuditLog {
  id: string;
  system_id?: string;
  user_id?: string;
  email: string;
  full_name?: string;
  role?: string;
  action: 'LOGIN_SUCCESS' | 'LOGIN_FAILED' | 'LOGOUT' | 'CLICK' | 'DOWNLOAD' | 'ACCOUNT_CREATED' | 'ACCOUNT_SUSPENDED' | 'ACCOUNT_ACTIVATED' | 'ACCOUNT_DELETED';
  ip_address: string;
  location?: string;
  geo_city?: string;
  geo_country?: string;
  user_agent?: string;
  status: 'SUCCESS' | 'FAILED' | 'BLOCKED';
  details?: string;
  created_at_wat: string;
  created_at?: string;
}

export interface TelemetryLog {
  id: string;
  system_id: string;
  method: string;
  path: string;
  status_code: number;
  latency_ms: number;
  client_ip: string;
  payload_snippet?: string;
  user_agent?: string;
  headers_json?: string;
  created_at?: string;
}

export interface ThreatIncident {
  id: string;
  system_id: string;
  incident_type: string;
  threat_classification: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  offending_ip: string;
  geo_country: string;
  geo_region: string;
  geo_city: string;
  geo_lat: number;
  geo_lng: number;
  asn: string;
  isp: string;
  is_proxy_or_vpn: boolean;
  target_endpoint: string;
  http_method: string;
  captured_payload: string;
  status: 'UNRESOLVED' | 'ACKNOWLEDGED' | 'RESOLVED';
  mitigation_blueprint: string;
  remediation_summary?: string;
  created_at_wat: string;
  created_at?: string;
  acknowledged_by?: string;
  resolved_at?: string;
}

export interface SyntheticProbe {
  id: string;
  system_id: string;
  name: string;
  target_url: string;
  method: string;
  expected_status: number;
  interval_seconds: number;
  is_enabled: boolean;
  last_run_at?: string;
  last_status: 'HEALTHY' | 'DEGRADED' | 'DOWN' | 'PENDING';
  last_ttfb_ms: number;
  last_dns_ms: number;
  last_tcp_ms: number;
  ssl_expiry_days?: number;
  uptime_percent: number;
  created_at?: string;
}

export interface ProbeHistoryRecord {
  id: string;
  probe_id: string;
  system_id: string;
  status_code?: number;
  ttfb_ms: number;
  dns_ms: number;
  tcp_ms: number;
  ssl_valid: boolean;
  ssl_days_remaining?: number;
  is_success: boolean;
  error_message?: string;
  checked_at: string;
}

export interface DatabaseQueryMetric {
  id: string;
  system_id: string;
  query_text: string;
  duration_ms: number;
  pool_active_connections: number;
  pool_idle_connections: number;
  pool_waiting_queries: number;
  exceeded_threshold: boolean; // >200ms
  created_at: string;
}

export interface AuditReportRecord {
  id: string;
  report_title: string;
  system_id: string;
  format: 'PDF' | 'CSV';
  period_start?: string;
  period_end?: string;
  health_score: number;
  total_incidents: number;
  file_path: string;
  generated_at_wat: string;
  created_at?: string;
}

/**
 * Format current date in West Africa Time (WAT / UTC+1)
 */
export function getWATFormattedDate(d: Date = new Date()): string {
  const options: Intl.DateTimeFormatOptions = {
    timeZone: CONFIG.TIMEZONE,
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  };
  return new Intl.DateTimeFormat('en-GB', options).format(d) + ' WAT';
}

/**
 * Helper to hash password using PBKDF2 with unique cryptographic salt
 */
export function hashPassword(password: string, salt?: string): { hash: string; salt: string } {
  const generatedSalt = salt || crypto.randomBytes(16).toString('hex');
  const hash = crypto.pbkdf2Sync(password, generatedSalt, 100000, 64, 'sha512').toString('hex');
  return { hash, salt: generatedSalt };
}

class DatabaseManager {
  private pgPool: Pool | null = null;
  private isPostgresConnected = false;

  // Embedded store for local dev & zero-config operation
  private memoryStore = {
    users: new Map<string, User>(),
    userAuditLogs: [] as UserAuditLog[],
    tenants: new Map<string, any>(),
    telemetryLogs: [] as TelemetryLog[],
    threatIncidents: [] as ThreatIncident[],
    syntheticProbes: new Map<string, SyntheticProbe>(),
    probeHistory: [] as ProbeHistoryRecord[],
    queryMetrics: [] as DatabaseQueryMetric[],
    auditReports: [] as AuditReportRecord[],
  };

  constructor() {
    if (CONFIG.DATABASE_URL) {
      try {
        this.pgPool = new Pool({
          connectionString: CONFIG.DATABASE_URL,
          max: 20,
          idleTimeoutMillis: 30000,
          connectionTimeoutMillis: 5000,
        });
      } catch (err) {
        console.warn('[DB] PostgreSQL init skipped, utilizing embedded memory store.');
      }
    }
  }

  public async initialize(): Promise<void> {
    if (this.pgPool) {
      try {
        const client = await this.pgPool.connect();
        const schemaPath = path.join(__dirname, 'schema.sql');
        if (fs.existsSync(schemaPath)) {
          const sql = fs.readFileSync(schemaPath, 'utf-8');
          await client.query(sql);
        }
        // Auto-migrate audit log columns, MFA columns, IP blocklist, upload scans, SOC cases & deception tables
        await client.query(`
          ALTER TABLE IF EXISTS users
          ADD COLUMN IF NOT EXISTS totp_secret VARCHAR(128),
          ADD COLUMN IF NOT EXISTS totp_enabled BOOLEAN DEFAULT FALSE;

          ALTER TABLE IF EXISTS user_audit_logs 
          ADD COLUMN IF NOT EXISTS system_id VARCHAR(64) DEFAULT 'NOUN-HRMS',
          ADD COLUMN IF NOT EXISTS full_name VARCHAR(255),
          ADD COLUMN IF NOT EXISTS role VARCHAR(64),
          ADD COLUMN IF NOT EXISTS location VARCHAR(255),
          ADD COLUMN IF NOT EXISTS geo_city VARCHAR(128),
          ADD COLUMN IF NOT EXISTS geo_country VARCHAR(128);

          CREATE TABLE IF NOT EXISTS soc_ip_blocklist (
            id VARCHAR(64) PRIMARY KEY,
            ip VARCHAR(64) UNIQUE NOT NULL,
            reason TEXT NOT NULL,
            threat_classification VARCHAR(255) NOT NULL,
            system_id VARCHAR(64) NOT NULL DEFAULT 'NOUN-HRMS & THE-WATCH-SOC',
            blocked_by VARCHAR(255) NOT NULL,
            blocked_at_wat VARCHAR(64) NOT NULL,
            expires_at_wat VARCHAR(128) NOT NULL DEFAULT 'PERMANENT (Until Unlocked by Super Admin)',
            status VARCHAR(32) NOT NULL DEFAULT 'ACTIVE',
            request_count_blocked INTEGER DEFAULT 0,
            unlocked_by VARCHAR(255),
            unlocked_at_wat VARCHAR(64),
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
          );

          CREATE TABLE IF NOT EXISTS file_upload_scans (
            scan_id VARCHAR(64) PRIMARY KEY,
            allowed BOOLEAN NOT NULL,
            verdict VARCHAR(32) NOT NULL,
            risk_score INTEGER NOT NULL DEFAULT 0,
            system_id VARCHAR(64) NOT NULL,
            file_name VARCHAR(512) NOT NULL,
            mime_type VARCHAR(128) NOT NULL,
            size_bytes INTEGER NOT NULL DEFAULT 0,
            sha256 VARCHAR(128) NOT NULL,
            md5 VARCHAR(64) NOT NULL,
            uploader_email VARCHAR(255) NOT NULL,
            uploader_name VARCHAR(255) NOT NULL,
            uploader_role VARCHAR(64) NOT NULL,
            client_ip VARCHAR(64) NOT NULL,
            target_endpoint VARCHAR(512) NOT NULL,
            scan_duration_ms INTEGER NOT NULL DEFAULT 1,
            findings_json TEXT,
            scanned_at_wat VARCHAR(64) NOT NULL,
            scanned_at_iso TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
          );

          CREATE TABLE IF NOT EXISTS soc_cases (
            id VARCHAR(64) PRIMARY KEY,
            payload_json TEXT NOT NULL,
            updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
          );

          CREATE TABLE IF NOT EXISTS zero_trust_deception_events (
            id VARCHAR(64) PRIMARY KEY,
            event_type VARCHAR(64) NOT NULL,
            payload_json TEXT NOT NULL,
            created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
          );

          DELETE FROM threat_incidents WHERE captured_payload LIKE 'Clicked <%';
          DELETE FROM soc_ip_blocklist WHERE blocked_by = 'The Watch Self-Defense WAF';
        `).catch(() => {});
        client.release();
        this.isPostgresConnected = true;
        console.log('[DB] Connected to PostgreSQL successfully.');
      } catch (err) {
        console.warn('[DB] Could not connect to PostgreSQL. Falling back to embedded in-memory repository.', (err as Error).message);
        this.isPostgresConnected = false;
      }
    }

    // Seed default users, tenants, and probes
    await this.seedDefaults();
  }

  private async seedDefaults(): Promise<void> {
    // 1. Seed Default Super Admin (reads credentials from environment variables first)
    const superAdminEmail = CONFIG.SUPER_ADMIN_EMAIL.toLowerCase().trim();
    const { hash, salt } = hashPassword(CONFIG.SUPER_ADMIN_INITIAL_PASSWORD);

    const superAdminUser: User = {
      id: 'usr-superadmin-001',
      email: superAdminEmail,
      password_hash: hash,
      salt,
      full_name: 'Abdulgaffar Bello',
      role: 'SUPER_ADMIN',
      status: 'ACTIVE',
      allowed_systems: 'ALL',
      failed_login_attempts: 0,
      locked_until: null,
      created_by: 'SYSTEM_BOOTSTRAP',
      created_at: new Date().toISOString(),
    };

    if (this.isPostgresConnected && this.pgPool) {
      try {
        await this.pgPool.query(
          `INSERT INTO users (id, email, password_hash, salt, full_name, role, status, allowed_systems, failed_login_attempts, created_by, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
           ON CONFLICT (email) DO NOTHING`,
          [
            superAdminUser.id,
            superAdminUser.email,
            superAdminUser.password_hash,
            superAdminUser.salt,
            superAdminUser.full_name,
            superAdminUser.role,
            superAdminUser.status,
            superAdminUser.allowed_systems,
            0,
            superAdminUser.created_by,
            superAdminUser.created_at,
          ]
        );
      } catch (e) {}
    }

    this.memoryStore.users.set(superAdminEmail, superAdminUser);

    // 2. Seed Default Institutional Operators
    const analystEmail = 'analyst.soc@noun.edu.ng';
    const { hash: aHash, salt: aSalt } = hashPassword(CONFIG.ANALYST_INITIAL_PASSWORD);
    this.memoryStore.users.set(analystEmail, {
      id: 'usr-analyst-002',
      email: analystEmail,
      password_hash: aHash,
      salt: aSalt,
      full_name: 'Ibrahim Danjuma (Lead Analyst)',
      role: 'SOC_ANALYST',
      status: 'ACTIVE',
      allowed_systems: 'NOUN-HRMS,Clinic-EHR',
      failed_login_attempts: 0,
      locked_until: null,
      created_by: superAdminEmail,
      created_at: new Date(Date.now() - 86400000).toISOString(),
    });

    // 3. Seed Tenants
    for (const [key, tenant] of Object.entries(REGISTERED_TENANTS)) {
      const tenantId = `tenant-${tenant.systemId.toLowerCase()}`;
      if (this.isPostgresConnected && this.pgPool) {
        try {
          await this.pgPool.query(
            `INSERT INTO tenants (id, system_id, name, api_key, api_secret, primary_contact, enabled)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (system_id) DO UPDATE SET 
               api_key = EXCLUDED.api_key,
               api_secret = EXCLUDED.api_secret,
               enabled = EXCLUDED.enabled`,
            [
              tenantId,
              tenant.systemId,
              tenant.name,
              tenant.apiKey,
              tenant.apiSecret,
              tenant.primaryContact,
              tenant.enabled,
            ]
          );
        } catch (e) {
          console.warn('[DB Seed Tenants Notice]:', (e as any)?.message);
        }
      }

      this.memoryStore.tenants.set(tenant.systemId, {
        id: tenantId,
        system_id: tenant.systemId,
        name: tenant.name,
        api_key: tenant.apiKey,
        api_secret: tenant.apiSecret,
        primary_contact: tenant.primaryContact,
        enabled: tenant.enabled,
        created_at: new Date().toISOString(),
      });
    }

    // 4. Seed Default Probes
    for (const probe of DEFAULT_PROBES) {
      this.memoryStore.syntheticProbes.set(probe.id, {
        id: probe.id,
        system_id: probe.systemId,
        name: probe.name,
        target_url: probe.targetUrl,
        method: probe.method,
        expected_status: probe.expectedStatus,
        interval_seconds: probe.intervalSeconds,
        is_enabled: probe.enabled,
        last_run_at: new Date().toISOString(),
        last_status: 'HEALTHY',
        last_ttfb_ms: 45.2,
        last_dns_ms: 12.1,
        last_tcp_ms: 18.4,
        ssl_expiry_days: 84,
        uptime_percent: 99.98,
        created_at: new Date().toISOString(),
      });
    }

    // 5. Seed initial audit log
    this.saveUserAuditLog({
      id: 'ual-init-001',
      user_id: superAdminUser.id,
      email: superAdminEmail,
      action: 'ACCOUNT_CREATED',
      ip_address: '102.89.23.45',
      user_agent: 'The Watch Bootstrap Agent v2.4',
      status: 'SUCCESS',
      details: 'Super Admin master account initialized with cryptographic PBKDF2 hash',
      created_at_wat: getWATFormattedDate(),
      created_at: new Date().toISOString(),
    });

    // 6. Seed initial Wireshark-style packet capture frames for NOUN-HRMS and THE-WATCH-SOC (Green, Amber Yellow, Red)
    const initialPackets: TelemetryLog[] = [
      {
        id: 'pkt-seed-001',
        system_id: 'NOUN-HRMS',
        method: 'GET',
        path: '/api/v1/staff/directory?page=1&limit=50',
        status_code: 200,
        latency_ms: 42,
        client_ip: '102.89.23.45',
        payload_snippet: 'Query: page=1, limit=50 | Response: 200 OK (50 staff records returned)',
        user_agent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/129.0.0.0',
        headers_json: JSON.stringify({
          verdict: 'ALLOWED_HEALTHY',
          direction: 'INBOUND_AND_OUTBOUND',
          protocol: 'HTTPS/TLSv1.3',
          sourcePort: 54210,
          destIp: '10.20.1.55 (NOUN-HRMS)',
          destPort: 443,
          lengthBytes: 4820,
        }),
        created_at: new Date(Date.now() - 45000).toISOString(),
      },
      {
        id: 'pkt-seed-002',
        system_id: 'THE-WATCH-SOC',
        method: 'POST',
        path: '/api/v1/auth/login',
        status_code: 200,
        latency_ms: 68,
        client_ip: '154.68.225.146',
        payload_snippet: '{"email":"abdulgaffarbello3477@gmail.com","status":"AUTHENTICATED_SUPER_ADMIN"}',
        user_agent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36',
        headers_json: JSON.stringify({
          verdict: 'ALLOWED_HEALTHY',
          direction: 'INBOUND_AND_OUTBOUND',
          protocol: 'HTTPS/TLSv1.3',
          sourcePort: 58914,
          destIp: '10.20.0.10 (THE-WATCH-SOC)',
          destPort: 443,
          lengthBytes: 1290,
        }),
        created_at: new Date(Date.now() - 38000).toISOString(),
      },
      {
        id: 'pkt-seed-003',
        system_id: 'NOUN-HRMS',
        method: 'POST',
        path: '/api/v1/payroll/export',
        status_code: 403,
        latency_ms: 4,
        client_ip: '194.26.29.112',
        payload_snippet: "dept_id=1' UNION SELECT staff_id, full_name, bvn, salary FROM staff_payroll WHERE '1'='1' -- [BLOCKED_BY_SOC_FIREWALL]",
        user_agent: 'sqlmap/1.7.2#stable (https://sqlmap.org)',
        headers_json: JSON.stringify({
          verdict: 'MALICIOUS_BLOCKED',
          threatClassification: 'SQLi UNION-Based Data Extraction',
          direction: 'INBOUND_REQ',
          protocol: 'HTTPS/TLSv1.3',
          sourcePort: 49822,
          destIp: '10.20.1.55 (NOUN-HRMS)',
          destPort: 443,
          lengthBytes: 948,
        }),
        created_at: new Date(Date.now() - 31000).toISOString(),
      },
      {
        id: 'pkt-seed-004',
        system_id: 'NOUN-HRMS',
        method: 'POST',
        path: '/api/v1/auth/session',
        status_code: 401,
        latency_ms: 89,
        client_ip: '105.112.44.19',
        payload_snippet: '{"email":"staff.registry@noun.edu.ng","error":"INVALID_PASSWORD_ATTEMPT"}',
        user_agent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/128.0.0.0',
        headers_json: JSON.stringify({
          verdict: 'UNSUCCESSFUL',
          direction: 'OUTBOUND_RES',
          protocol: 'HTTPS/TLSv1.3',
          sourcePort: 51204,
          destIp: '10.20.1.55 (NOUN-HRMS)',
          destPort: 443,
          lengthBytes: 612,
        }),
        created_at: new Date(Date.now() - 25000).toISOString(),
      },
      {
        id: 'pkt-seed-005',
        system_id: 'THE-WATCH-SOC',
        method: 'GET',
        path: '/api/v1/admin/config/../../etc/passwd',
        status_code: 403,
        latency_ms: 2,
        client_ip: '45.154.255.89',
        payload_snippet: '[BLOCKED_BY_SOC_FIREWALL] Directory Traversal & Sensitive File Exposure Attempt Dropped',
        user_agent: 'curl/8.4.0',
        headers_json: JSON.stringify({
          verdict: 'MALICIOUS_BLOCKED',
          threatClassification: 'Directory Traversal & Sensitive File Exposure',
          direction: 'INBOUND_REQ',
          protocol: 'HTTP/1.1',
          sourcePort: 60112,
          destIp: '10.20.0.10 (THE-WATCH-SOC)',
          destPort: 443,
          lengthBytes: 514,
        }),
        created_at: new Date(Date.now() - 19000).toISOString(),
      },
      {
        id: 'pkt-seed-006',
        system_id: 'NOUN-HRMS',
        method: 'GET',
        path: '/api/v1/registry/file-requests/missing-dossier-992',
        status_code: 404,
        latency_ms: 31,
        client_ip: '102.89.34.12',
        payload_snippet: '{"error":"RESOURCE_NOT_FOUND","message":"Requested personnel dossier ID 992 does not exist"}',
        user_agent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edge/128.0.0.0',
        headers_json: JSON.stringify({
          verdict: 'UNSUCCESSFUL',
          direction: 'OUTBOUND_RES',
          protocol: 'HTTPS/TLSv1.3',
          sourcePort: 55390,
          destIp: '10.20.1.55 (NOUN-HRMS)',
          destPort: 443,
          lengthBytes: 540,
        }),
        created_at: new Date(Date.now() - 12000).toISOString(),
      },
      {
        id: 'pkt-seed-007',
        system_id: 'THE-WATCH-SOC',
        method: 'GET',
        path: '/api/v1/soc/metrics',
        status_code: 200,
        latency_ms: 19,
        client_ip: '154.68.225.146',
        payload_snippet: '{"mttdSec":14,"mttrMin":18,"slaCompliancePercent":100,"status":"HEALTHY_STREAM"}',
        user_agent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/129.0.0.0',
        headers_json: JSON.stringify({
          verdict: 'ALLOWED_HEALTHY',
          direction: 'INBOUND_AND_OUTBOUND',
          protocol: 'HTTPS/TLSv1.3',
          sourcePort: 58920,
          destIp: '10.20.0.10 (THE-WATCH-SOC)',
          destPort: 443,
          lengthBytes: 1840,
        }),
        created_at: new Date(Date.now() - 6000).toISOString(),
      },
    ];

    for (const pkt of initialPackets) {
      this.memoryStore.telemetryLogs.push(pkt);
    }
  }

  // ===================== USER MANAGEMENT =====================
  public async getUserByEmail(email: string): Promise<User | null> {
    const cleanEmail = email.toLowerCase().trim();

    if (this.isPostgresConnected && this.pgPool) {
      try {
        const res = await this.pgPool.query('SELECT * FROM users WHERE LOWER(email) = $1', [cleanEmail]);
        return res.rows[0] || null;
      } catch (e) {}
    }

    for (const user of this.memoryStore.users.values()) {
      if (user.email.toLowerCase() === cleanEmail) {
        return user;
      }
    }
    return null;
  }

  public async getUserById(id: string): Promise<User | null> {
    if (this.isPostgresConnected && this.pgPool) {
      try {
        const res = await this.pgPool.query('SELECT * FROM users WHERE id = $1', [id]);
        return res.rows[0] || null;
      } catch (e) {}
    }

    for (const user of this.memoryStore.users.values()) {
      if (user.id === id) {
        return user;
      }
    }
    return null;
  }

  public async getAllUsers(): Promise<Omit<User, 'password_hash' | 'salt'>[]> {
    if (this.isPostgresConnected && this.pgPool) {
      try {
        const res = await this.pgPool.query(
          'SELECT id, email, full_name, role, status, allowed_systems, failed_login_attempts, locked_until, last_login_at, last_login_ip, created_by, created_at FROM users ORDER BY created_at DESC'
        );
        return res.rows;
      } catch (e) {}
    }

    return Array.from(this.memoryStore.users.values()).map((u) => {
      const { password_hash, salt, ...safeUser } = u;
      return safeUser;
    });
  }

  public async saveUser(user: User): Promise<void> {
    if (!user.id) user.id = `usr-${Date.now()}-${Math.random().toString(36).substr(2, 6)}`;
    if (!user.created_at) user.created_at = new Date().toISOString();
    user.email = user.email.toLowerCase().trim();

    if (this.isPostgresConnected && this.pgPool) {
      try {
        await this.pgPool.query(
          `INSERT INTO users (id, email, password_hash, salt, full_name, role, status, allowed_systems, failed_login_attempts, created_by, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
          [
            user.id,
            user.email,
            user.password_hash,
            user.salt,
            user.full_name,
            user.role,
            user.status,
            user.allowed_systems || 'ALL',
            user.failed_login_attempts || 0,
            user.created_by || 'SUPER_ADMIN',
            user.created_at,
          ]
        );
      } catch (e) {}
    }

    this.memoryStore.users.set(user.email, user);
  }

  public async updateUserStatus(id: string, status: 'ACTIVE' | 'SUSPENDED'): Promise<User | null> {
    if (this.isPostgresConnected && this.pgPool) {
      try {
        const res = await this.pgPool.query('UPDATE users SET status = $1 WHERE id = $2 RETURNING *', [status, id]);
        if (res.rows.length > 0) return res.rows[0];
      } catch (e) {}
    }

    for (const user of this.memoryStore.users.values()) {
      if (user.id === id) {
        user.status = status;
        return user;
      }
    }
    return null;
  }

  public async updateUserLoginMetrics(id: string, ip: string): Promise<void> {
    const now = new Date().toISOString();

    if (this.isPostgresConnected && this.pgPool) {
      try {
        await this.pgPool.query(
          'UPDATE users SET last_login_at = $1, last_login_ip = $2, failed_login_attempts = 0, locked_until = NULL WHERE id = $3',
          [now, ip, id]
        );
      } catch (e) {}
    }

    for (const user of this.memoryStore.users.values()) {
      if (user.id === id) {
        user.last_login_at = now;
        user.last_login_ip = ip;
        user.failed_login_attempts = 0;
        user.locked_until = null;
        break;
      }
    }
  }

  public async incrementFailedLoginAttempts(email: string, lockUntil?: string): Promise<void> {
    const cleanEmail = email.toLowerCase().trim();

    if (this.isPostgresConnected && this.pgPool) {
      try {
        await this.pgPool.query(
          'UPDATE users SET failed_login_attempts = failed_login_attempts + 1, locked_until = COALESCE($1, locked_until) WHERE LOWER(email) = $2',
          [lockUntil || null, cleanEmail]
        );
      } catch (e) {}
    }

    const user = this.memoryStore.users.get(cleanEmail);
    if (user) {
      user.failed_login_attempts = (user.failed_login_attempts || 0) + 1;
      if (lockUntil) user.locked_until = lockUntil;
    }
  }

  public async updateUserPassword(id: string, passwordHash: string, salt: string): Promise<boolean> {
    if (this.isPostgresConnected && this.pgPool) {
      try {
        await this.pgPool.query(
          'UPDATE users SET password_hash = $1, salt = $2, failed_login_attempts = 0, locked_until = NULL WHERE id = $3',
          [passwordHash, salt, id]
        );
      } catch (e) {}
    }

    for (const user of this.memoryStore.users.values()) {
      if (user.id === id) {
        user.password_hash = passwordHash;
        user.salt = salt;
        user.failed_login_attempts = 0;
        user.locked_until = null;
        return true;
      }
    }
    return this.isPostgresConnected;
  }

  public async updateUserTotp(id: string, totpSecret: string | null, totpEnabled: boolean): Promise<boolean> {
    if (this.isPostgresConnected && this.pgPool) {
      try {
        await this.pgPool.query(
          'UPDATE users SET totp_secret = $1, totp_enabled = $2 WHERE id = $3',
          [totpSecret, totpEnabled, id]
        );
      } catch (e) {}
    }

    for (const user of this.memoryStore.users.values()) {
      if (user.id === id) {
        user.totp_secret = totpSecret;
        user.totp_enabled = totpEnabled;
        return true;
      }
    }
    return this.isPostgresConnected;
  }

  public async deleteUser(id: string): Promise<boolean> {
    if (this.isPostgresConnected && this.pgPool) {
      try {
        const res = await this.pgPool.query('DELETE FROM users WHERE id = $1', [id]);
        return (res.rowCount || 0) > 0;
      } catch (e) {}
    }

    for (const [key, user] of this.memoryStore.users.entries()) {
      if (user.id === id) {
        this.memoryStore.users.delete(key);
        return true;
      }
    }
    return false;
  }

  // ===================== USER AUDIT LOGS =====================
  public async saveUserAuditLog(log: UserAuditLog): Promise<void> {
    if (!log.id) log.id = `ual-${Date.now()}-${Math.random().toString(36).substr(2, 6)}`;
    if (!log.created_at) log.created_at = new Date().toISOString();
    if (!log.created_at_wat) log.created_at_wat = getWATFormattedDate();

    if (this.isPostgresConnected && this.pgPool) {
      try {
        await this.pgPool.query(
          `INSERT INTO user_audit_logs (id, system_id, user_id, email, full_name, role, action, ip_address, location, geo_city, geo_country, user_agent, status, details, created_at_wat, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)`,
          [
            log.id,
            log.system_id || 'NOUN-HRMS',
            log.user_id || null,
            log.email,
            log.full_name || null,
            log.role || null,
            log.action,
            log.ip_address,
            log.location || null,
            log.geo_city || null,
            log.geo_country || null,
            log.user_agent || null,
            log.status,
            log.details || null,
            log.created_at_wat,
            log.created_at,
          ]
        );
      } catch (e) {
        // Fallback for older table schema without system_id
        try {
          await this.pgPool.query(
            `INSERT INTO user_audit_logs (id, user_id, email, full_name, role, action, ip_address, location, geo_city, geo_country, user_agent, status, details, created_at_wat, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)`,
            [
              log.id,
              log.user_id || null,
              log.email,
              log.full_name || null,
              log.role || null,
              log.action,
              log.ip_address,
              log.location || null,
              log.geo_city || null,
              log.geo_country || null,
              log.user_agent || null,
              log.status,
              log.details || null,
              log.created_at_wat,
              log.created_at,
            ]
          );
        } catch {}
      }
    }

    this.memoryStore.userAuditLogs.unshift(log);
    if (this.memoryStore.userAuditLogs.length > 2000) {
      this.memoryStore.userAuditLogs.length = 2000;
    }
  }

  public async getUserAuditLogs(limit: number = 100, systemId?: string): Promise<UserAuditLog[]> {
    if (this.isPostgresConnected && this.pgPool) {
      try {
        if (systemId && systemId !== 'ALL') {
          const res = await this.pgPool.query(
            'SELECT * FROM user_audit_logs WHERE system_id = $1 OR system_id IS NULL ORDER BY created_at DESC LIMIT $2',
            [systemId, limit]
          );
          return res.rows;
        }
        const res = await this.pgPool.query('SELECT * FROM user_audit_logs ORDER BY created_at DESC LIMIT $1', [limit]);
        return res.rows;
      } catch (e) {}
    }

    if (systemId && systemId !== 'ALL') {
      return this.memoryStore.userAuditLogs
        .filter((l) => !l.system_id || l.system_id === systemId)
        .slice(0, limit);
    }

    return this.memoryStore.userAuditLogs.slice(0, limit);
  }

  // ===================== TENANTS =====================
  public async getTenantByApiKey(apiKey: string): Promise<any | null> {
    if (this.isPostgresConnected && this.pgPool) {
      try {
        const res = await this.pgPool.query('SELECT * FROM tenants WHERE api_key = $1 AND enabled = true', [apiKey]);
        if (res.rows[0]) return res.rows[0];
      } catch (e) {}
    }
    for (const tenant of this.memoryStore.tenants.values()) {
      if (tenant.api_key === apiKey && tenant.enabled) {
        return tenant;
      }
    }
    // Fallback to REGISTERED_TENANTS with Postgres auto-heal
    for (const tenant of Object.values(REGISTERED_TENANTS)) {
      if (tenant.apiKey === apiKey && tenant.enabled) {
        const tenantObj = {
          id: `tenant-${tenant.systemId.toLowerCase()}`,
          system_id: tenant.systemId,
          name: tenant.name,
          api_key: tenant.apiKey,
          api_secret: tenant.apiSecret,
          primary_contact: tenant.primaryContact,
          enabled: tenant.enabled,
        };
        if (this.isPostgresConnected && this.pgPool) {
          this.pgPool.query(
            `INSERT INTO tenants (id, system_id, name, api_key, api_secret, primary_contact, enabled)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (system_id) DO UPDATE SET api_key = EXCLUDED.api_key, enabled = EXCLUDED.enabled`,
            [
              tenantObj.id,
              tenantObj.system_id,
              tenantObj.name,
              tenantObj.api_key,
              tenantObj.api_secret,
              tenantObj.primary_contact,
              tenantObj.enabled,
            ]
          ).catch(() => {});
        }
        return tenantObj;
      }
    }
    return null;
  }

  public async getTenantBySystemId(systemId: string): Promise<any | null> {
    if (this.isPostgresConnected && this.pgPool) {
      try {
        const res = await this.pgPool.query('SELECT * FROM tenants WHERE system_id = $1', [systemId]);
        if (res.rows[0]) return res.rows[0];
      } catch (e) {}
    }
    const mem = this.memoryStore.tenants.get(systemId);
    if (mem) return mem;

    const reg = REGISTERED_TENANTS[systemId];
    if (reg) {
      return {
        id: `tenant-${reg.systemId.toLowerCase()}`,
        system_id: reg.systemId,
        name: reg.name,
        api_key: reg.apiKey,
        api_secret: reg.apiSecret,
        primary_contact: reg.primaryContact,
        enabled: reg.enabled,
      };
    }
    return null;
  }

  public async getAllTenants(): Promise<any[]> {
    if (this.isPostgresConnected && this.pgPool) {
      try {
        const res = await this.pgPool.query('SELECT * FROM tenants ORDER BY system_id ASC');
        return res.rows;
      } catch (e) {}
    }
    return Array.from(this.memoryStore.tenants.values());
  }

  // ===================== TELEMETRY LOGS =====================
  public normalizeSystemId(systemId?: string): string {
    const raw = String(systemId || '').trim();
    if (!raw) return 'NOUN-HRMS';
    const compact = raw.toUpperCase().replace(/[^A-Z0-9]/g, '');
    if (compact === 'NOUNHRMS' || compact === 'HRMS' || compact === 'NOUNHRMSPORTAL') {
      return 'NOUN-HRMS';
    }
    if (compact === 'THEWATCHSOC' || compact === 'THEWATCH' || compact === 'WATCHSOC') {
      return 'THE-WATCH-SOC';
    }
    if (compact === 'CLINICEHR') {
      return 'Clinic-EHR';
    }
    if (compact === 'SECURITYDISPATCH') {
      return 'Security-Dispatch';
    }
    return raw;
  }

  public async saveTelemetryLog(log: TelemetryLog): Promise<void> {
    if (!log.id) log.id = `tel-${Date.now()}-${Math.random().toString(36).substr(2, 6)}`;
    if (!log.created_at) log.created_at = new Date().toISOString();

    const safeLog: TelemetryLog = {
      ...log,
      id: String(log.id).slice(0, 64),
      system_id: this.normalizeSystemId(log.system_id).slice(0, 64),
      method: String(log.method || 'GET').toUpperCase().slice(0, 16),
      path: String(log.path || '/').slice(0, 1024),
      status_code: Number.isFinite(Number(log.status_code)) ? Number(log.status_code) : 200,
      latency_ms: Number.isFinite(Number(log.latency_ms)) ? Number(log.latency_ms) : 0,
      client_ip: String(log.client_ip || '127.0.0.1').slice(0, 64),
      payload_snippet: log.payload_snippet ? String(log.payload_snippet).slice(0, 4000) : undefined,
      user_agent: log.user_agent ? String(log.user_agent).slice(0, 512) : undefined,
      headers_json: log.headers_json ? String(log.headers_json).slice(0, 4000) : undefined,
      created_at: log.created_at,
    };

    if (this.isPostgresConnected && this.pgPool) {
      try {
        await this.pgPool.query(
          `INSERT INTO telemetry_logs (id, system_id, method, path, status_code, latency_ms, client_ip, payload_snippet, user_agent, headers_json, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
           ON CONFLICT (id) DO NOTHING`,
          [
            safeLog.id,
            safeLog.system_id,
            safeLog.method,
            safeLog.path,
            safeLog.status_code,
            safeLog.latency_ms,
            safeLog.client_ip,
            safeLog.payload_snippet || null,
            safeLog.user_agent || null,
            safeLog.headers_json || null,
            safeLog.created_at,
          ]
        );
      } catch (e: any) {
        if (safeLog.system_id !== 'THE-WATCH-SOC') {
          console.warn(`[DB] Telemetry insert fallback (${safeLog.system_id}):`, e?.message);
        }
      }
    }

    this.memoryStore.telemetryLogs.unshift(safeLog);
    if (this.memoryStore.telemetryLogs.length > 5000) {
      // Partitioned retention: keep up to 3500 monitored-tenant logs (NOUN-HRMS, etc.) and 1500 THE-WATCH-SOC logs
      const tenantLogs: TelemetryLog[] = [];
      const watchLogs: TelemetryLog[] = [];
      for (const entry of this.memoryStore.telemetryLogs) {
        if (entry.system_id === 'THE-WATCH-SOC') {
          if (watchLogs.length < 1500) watchLogs.push(entry);
        } else {
          if (tenantLogs.length < 3500) tenantLogs.push(entry);
        }
      }
      this.memoryStore.telemetryLogs = [...tenantLogs, ...watchLogs].sort((a, b) => {
        const tA = a.created_at ? new Date(a.created_at).getTime() : 0;
        const tB = b.created_at ? new Date(b.created_at).getTime() : 0;
        return tB - tA;
      });
    }
  }

  public async getTelemetryLogs(systemId?: string, limit: number = 50): Promise<TelemetryLog[]> {
    const normalizedId = systemId && systemId !== 'ALL' ? this.normalizeSystemId(systemId) : undefined;

    if (this.isPostgresConnected && this.pgPool) {
      try {
        const query = normalizedId
          ? 'SELECT * FROM telemetry_logs WHERE system_id = $1 ORDER BY created_at DESC LIMIT $2'
          : 'SELECT * FROM telemetry_logs ORDER BY created_at DESC LIMIT $1';
        const params = normalizedId ? [normalizedId, limit] : [limit];
        const res = await this.pgPool.query(query, params);
        return res.rows;
      } catch (e) {}
    }

    let logs = this.memoryStore.telemetryLogs;
    if (normalizedId) {
      logs = logs.filter((l) => l.system_id === normalizedId);
    }
    return logs.slice(0, limit);
  }

  public async getRecentTelemetryLogs(systemId: string = 'ALL', limit: number = 150): Promise<TelemetryLog[]> {
    const isAll = !systemId || systemId === 'ALL' || systemId === 'ALL_SYSTEMS';
    const normalizedId = isAll ? 'ALL' : this.normalizeSystemId(systemId);
    const mergedMap = new Map<string, TelemetryLog>();

    if (this.isPostgresConnected && this.pgPool) {
      try {
        const result = isAll
          ? await this.pgPool.query(
              `SELECT * FROM telemetry_logs ORDER BY created_at DESC LIMIT $1`,
              [limit]
            )
          : await this.pgPool.query(
              `SELECT * FROM telemetry_logs WHERE system_id = $1 ORDER BY created_at DESC LIMIT $2`,
              [normalizedId, limit]
            );
        for (const row of result.rows) {
          mergedMap.set(row.id, row);
        }
      } catch (e) {}
    }

    const memLogs = isAll
      ? this.memoryStore.telemetryLogs
      : this.memoryStore.telemetryLogs.filter((l) => l.system_id === normalizedId);

    for (const item of memLogs) {
      if (!mergedMap.has(item.id)) {
        mergedMap.set(item.id, item);
      }
    }

    return Array.from(mergedMap.values())
      .sort((a, b) => {
        const tA = a.created_at ? new Date(a.created_at).getTime() : 0;
        const tB = b.created_at ? new Date(b.created_at).getTime() : 0;
        return tB - tA;
      })
      .slice(0, limit);
  }

  // ===================== THREAT INCIDENTS =====================
  public async saveIncident(incident: ThreatIncident): Promise<void> {
    if (!incident.id) incident.id = `inc-${Date.now()}-${Math.random().toString(36).substr(2, 6)}`;
    if (!incident.created_at) incident.created_at = new Date().toISOString();
    if (!incident.created_at_wat) incident.created_at_wat = getWATFormattedDate();
    if (!incident.status) incident.status = 'UNRESOLVED';

    if (this.isPostgresConnected && this.pgPool) {
      try {
        await this.pgPool.query(
          `INSERT INTO threat_incidents 
           (id, system_id, incident_type, threat_classification, severity, offending_ip, geo_country, geo_region, geo_city, geo_lat, geo_lng, asn, isp, is_proxy_or_vpn, target_endpoint, http_method, captured_payload, status, mitigation_blueprint, remediation_summary, created_at_wat, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22)`,
          [
            incident.id,
            incident.system_id,
            incident.incident_type,
            incident.threat_classification,
            incident.severity,
            incident.offending_ip,
            incident.geo_country,
            incident.geo_region,
            incident.geo_city,
            incident.geo_lat,
            incident.geo_lng,
            incident.asn,
            incident.isp,
            incident.is_proxy_or_vpn,
            incident.target_endpoint,
            incident.http_method,
            incident.captured_payload,
            incident.status,
            incident.mitigation_blueprint,
            incident.remediation_summary || null,
            incident.created_at_wat,
            incident.created_at,
          ]
        );
      } catch (e) {}
    }

    this.memoryStore.threatIncidents.unshift(incident);
    if (this.memoryStore.threatIncidents.length > 1000) {
      this.memoryStore.threatIncidents.length = 1000;
    }
  }

  public async getIncidents(options: {
    systemId?: string;
    severity?: string;
    status?: string;
    limit?: number;
  } = {}): Promise<ThreatIncident[]> {
    const { systemId, severity, status, limit = 50 } = options;

    if (this.isPostgresConnected && this.pgPool) {
      try {
        const conditions: string[] = [];
        const params: any[] = [];
        let pIdx = 1;

        if (systemId) {
          conditions.push(`system_id = $${pIdx++}`);
          params.push(systemId);
        }
        if (severity) {
          conditions.push(`severity = $${pIdx++}`);
          params.push(severity);
        }
        if (status) {
          conditions.push(`status = $${pIdx++}`);
          params.push(status);
        }

        const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
        params.push(limit);
        const query = `SELECT * FROM threat_incidents ${whereClause} ORDER BY created_at DESC LIMIT $${pIdx}`;
        const res = await this.pgPool.query(query, params);
        return res.rows;
      } catch (e) {}
    }

    let items = this.memoryStore.threatIncidents;
    if (systemId) items = items.filter((i) => i.system_id === systemId);
    if (severity) items = items.filter((i) => i.severity === severity);
    if (status) items = items.filter((i) => i.status === status);

    return items.slice(0, limit);
  }

  public async updateIncidentStatus(
    id: string,
    status: 'ACKNOWLEDGED' | 'RESOLVED',
    adminUser: string = 'Security-Admin'
  ): Promise<ThreatIncident | null> {
    const resolvedAt = status === 'RESOLVED' ? new Date().toISOString() : undefined;

    // 1. Always update in memory store
    const memInc = this.memoryStore.threatIncidents.find((i) => i.id === id);
    if (memInc) {
      memInc.status = status;
      memInc.acknowledged_by = adminUser;
      if (resolvedAt) memInc.resolved_at = resolvedAt;
    }

    // 2. If Postgres connected, update or upsert in Postgres
    if (this.isPostgresConnected && this.pgPool) {
      try {
        const res = await this.pgPool.query(
          `UPDATE threat_incidents 
           SET status = $1, acknowledged_by = $2, resolved_at = $3 
           WHERE id = $4 RETURNING *`,
          [status, adminUser, resolvedAt || null, id]
        );
        if (res.rows.length > 0) {
          return res.rows[0];
        } else if (memInc) {
          // If in memoryStore but not yet in Postgres, insert it
          await this.pgPool.query(
            `INSERT INTO threat_incidents 
             (id, system_id, incident_type, threat_classification, severity, offending_ip, geo_country, geo_region, geo_city, geo_lat, geo_lng, asn, isp, is_proxy_or_vpn, target_endpoint, http_method, captured_payload, status, mitigation_blueprint, remediation_summary, created_at_wat, created_at, acknowledged_by, resolved_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24)
             ON CONFLICT (id) DO UPDATE SET status = EXCLUDED.status, acknowledged_by = EXCLUDED.acknowledged_by, resolved_at = EXCLUDED.resolved_at`,
            [
              memInc.id,
              memInc.system_id,
              memInc.incident_type,
              memInc.threat_classification,
              memInc.severity,
              memInc.offending_ip,
              memInc.geo_country,
              memInc.geo_region,
              memInc.geo_city,
              memInc.geo_lat,
              memInc.geo_lng,
              memInc.asn,
              memInc.isp,
              memInc.is_proxy_or_vpn,
              memInc.target_endpoint,
              memInc.http_method,
              memInc.captured_payload,
              status,
              memInc.mitigation_blueprint,
              memInc.remediation_summary || null,
              memInc.created_at_wat,
              memInc.created_at || new Date().toISOString(),
              adminUser,
              resolvedAt || null,
            ]
          );
        }
      } catch (e) {
        console.warn('[DB updateIncidentStatus Notice]:', (e as any)?.message);
      }
    }

    return memInc || null;
  }

  // ===================== SYNTHETIC PROBES =====================
  public async getProbes(systemId?: string): Promise<SyntheticProbe[]> {
    if (this.isPostgresConnected && this.pgPool) {
      try {
        const query = systemId
          ? 'SELECT * FROM synthetic_probes WHERE system_id = $1 ORDER BY id ASC'
          : 'SELECT * FROM synthetic_probes ORDER BY id ASC';
        const params = systemId ? [systemId] : [];
        const res = await this.pgPool.query(query, params);
        return res.rows;
      } catch (e) {}
    }

    let probes = Array.from(this.memoryStore.syntheticProbes.values());
    if (systemId) {
      probes = probes.filter((p) => p.system_id === systemId);
    }
    return probes;
  }

  public async updateProbeMetrics(
    probeId: string,
    data: {
      status: 'HEALTHY' | 'DEGRADED' | 'DOWN';
      ttfbMs: number;
      dnsMs: number;
      tcpMs: number;
      sslExpiryDays?: number;
      isSuccess: boolean;
      errorMessage?: string;
    }
  ): Promise<void> {
    const now = new Date().toISOString();

    if (this.isPostgresConnected && this.pgPool) {
      try {
        await this.pgPool.query(
          `UPDATE synthetic_probes 
           SET last_status = $1, last_ttfb_ms = $2, last_dns_ms = $3, last_tcp_ms = $4,
               ssl_expiry_days = $5, last_run_at = $6
           WHERE id = $7`,
          [data.status, data.ttfbMs, data.dnsMs, data.tcpMs, data.sslExpiryDays || null, now, probeId]
        );
      } catch (e) {}
    }

    const probe = this.memoryStore.syntheticProbes.get(probeId);
    if (probe) {
      probe.last_status = data.status;
      probe.last_ttfb_ms = data.ttfbMs;
      probe.last_dns_ms = data.dnsMs;
      probe.last_tcp_ms = data.tcpMs;
      if (data.sslExpiryDays !== undefined) probe.ssl_expiry_days = data.sslExpiryDays;
      probe.last_run_at = now;

      const history = this.memoryStore.probeHistory.filter((h) => h.probe_id === probeId);
      if (history.length > 0) {
        const successCount = history.filter((h) => h.is_success).length;
        probe.uptime_percent = Math.round((successCount / history.length) * 10000) / 100;
      }
    }

    const historyRecord: ProbeHistoryRecord = {
      id: `ph-${Date.now()}-${Math.random().toString(36).substr(2, 6)}`,
      probe_id: probeId,
      system_id: probe ? probe.system_id : 'UNKNOWN',
      ttfb_ms: data.ttfbMs,
      dns_ms: data.dnsMs,
      tcp_ms: data.tcpMs,
      ssl_valid: (data.sslExpiryDays || 0) > 0,
      ssl_days_remaining: data.sslExpiryDays,
      is_success: data.isSuccess,
      error_message: data.errorMessage,
      checked_at: now,
    };

    this.memoryStore.probeHistory.unshift(historyRecord);
    if (this.memoryStore.probeHistory.length > 1000) {
      this.memoryStore.probeHistory.length = 1000;
    }
  }

  public async getProbeHistory(probeId: string, limit: number = 30): Promise<ProbeHistoryRecord[]> {
    let items = this.memoryStore.probeHistory.filter((h) => h.probe_id === probeId);
    return items.slice(0, limit);
  }

  // ===================== DATABASE QUERY METRICS =====================
  public async saveQueryMetric(metric: DatabaseQueryMetric): Promise<void> {
    if (!metric.id) metric.id = `qm-${Date.now()}-${Math.random().toString(36).substr(2, 6)}`;
    if (!metric.created_at) metric.created_at = new Date().toISOString();

    this.memoryStore.queryMetrics.unshift(metric);
    if (this.memoryStore.queryMetrics.length > 500) {
      this.memoryStore.queryMetrics.length = 500;
    }
  }

  public async getQueryMetrics(systemId?: string, slowOnly: boolean = false, limit: number = 50): Promise<DatabaseQueryMetric[]> {
    let list = this.memoryStore.queryMetrics;
    if (systemId) list = list.filter((q) => q.system_id === systemId);
    if (slowOnly) list = list.filter((q) => q.exceeded_threshold || q.duration_ms > 200);
    return list.slice(0, limit);
  }

  // ===================== AUDIT REPORTS =====================
  public async saveAuditReport(report: AuditReportRecord): Promise<void> {
    this.memoryStore.auditReports.unshift(report);
  }

  public async getAuditReports(systemId?: string): Promise<AuditReportRecord[]> {
    let reports = this.memoryStore.auditReports;
    if (systemId) reports = reports.filter((r) => r.system_id === systemId);
    return reports;
  }

  // ===================== PERMANENT SOC IP BLOCKLIST =====================
  public async saveBlockedIp(entry: {
    id: string;
    ip: string;
    reason: string;
    threatClassification: string;
    systemId: string;
    blockedBy: string;
    blockedAtWat: string;
    expiresAtWat: string;
    status: 'ACTIVE' | 'REVOKED';
    requestCountBlocked: number;
  }): Promise<void> {
    if (this.isPostgresConnected && this.pgPool) {
      try {
        await this.pgPool.query(
          `INSERT INTO soc_ip_blocklist (id, ip, reason, threat_classification, system_id, blocked_by, blocked_at_wat, expires_at_wat, status, request_count_blocked)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
           ON CONFLICT (ip) DO UPDATE SET
             reason = EXCLUDED.reason,
             threat_classification = EXCLUDED.threat_classification,
             system_id = EXCLUDED.system_id,
             blocked_by = EXCLUDED.blocked_by,
             blocked_at_wat = EXCLUDED.blocked_at_wat,
             expires_at_wat = EXCLUDED.expires_at_wat,
             status = EXCLUDED.status`,
          [
            entry.id,
            entry.ip,
            entry.reason,
            entry.threatClassification,
            entry.systemId,
            entry.blockedBy,
            entry.blockedAtWat,
            entry.expiresAtWat,
            entry.status,
            entry.requestCountBlocked || 0,
          ]
        );
      } catch (e) {}
    }
  }

  public async getBlockedIps(): Promise<any[]> {
    if (this.isPostgresConnected && this.pgPool) {
      try {
        const res = await this.pgPool.query('SELECT * FROM soc_ip_blocklist ORDER BY created_at DESC');
        return res.rows;
      } catch (e) {}
    }
    return [];
  }

  public async updateBlockedIpStatus(
    ip: string,
    status: 'ACTIVE' | 'REVOKED',
    unlockedBy?: string,
    unlockedAtWat?: string
  ): Promise<void> {
    if (this.isPostgresConnected && this.pgPool) {
      try {
        await this.pgPool.query(
          `UPDATE soc_ip_blocklist
           SET status = $1, unlocked_by = $2, unlocked_at_wat = $3
           WHERE ip = $4`,
          [status, unlockedBy || null, unlockedAtWat || null, ip]
        );
      } catch (e) {}
    }
  }

  public async incrementBlockedIpCount(ip: string): Promise<void> {
    if (this.isPostgresConnected && this.pgPool) {
      try {
        await this.pgPool.query(
          `UPDATE soc_ip_blocklist SET request_count_blocked = request_count_blocked + 1 WHERE ip = $1`,
          [ip]
        );
      } catch (e) {}
    }
  }

  // ===================== PERSISTENT FILE UPLOAD SCANS (POSTGRES) =====================
  public async saveFileUploadScan(scan: any): Promise<void> {
    if (this.isPostgresConnected && this.pgPool) {
      try {
        await this.pgPool.query(
          `INSERT INTO file_upload_scans
           (scan_id, allowed, verdict, risk_score, system_id, file_name, mime_type, size_bytes, sha256, md5, uploader_email, uploader_name, uploader_role, client_ip, target_endpoint, scan_duration_ms, findings_json, scanned_at_wat, scanned_at_iso)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)
           ON CONFLICT (scan_id) DO NOTHING`,
          [
            String(scan.scanId).slice(0, 64),
            Boolean(scan.allowed),
            String(scan.verdict).slice(0, 32),
            Number(scan.riskScore || 0),
            String(scan.systemId || 'NOUN-HRMS').slice(0, 64),
            String(scan.fileName || 'file.bin').slice(0, 512),
            String(scan.mimeType || 'application/octet-stream').slice(0, 128),
            Number(scan.sizeBytes || 0),
            String(scan.sha256 || '').slice(0, 128),
            String(scan.md5 || '').slice(0, 64),
            String(scan.uploaderEmail || 'staff@noun.edu.ng').slice(0, 255),
            String(scan.uploaderName || 'NOUN HRMS Staff').slice(0, 255),
            String(scan.uploaderRole || 'STAFF').slice(0, 64),
            String(scan.clientIp || '127.0.0.1').slice(0, 64),
            String(scan.targetEndpoint || '/api/documents/upload').slice(0, 512),
            Number(scan.scanDurationMs || 1),
            JSON.stringify(scan.findings || []),
            String(scan.scannedAtWat || getWATFormattedDate()).slice(0, 64),
            scan.scannedAtIso || new Date().toISOString(),
          ]
        );
      } catch (e) {}
    }
  }

  public async getPersistedFileUploadScans(limit = 100): Promise<any[]> {
    if (this.isPostgresConnected && this.pgPool) {
      try {
        const res = await this.pgPool.query(
          `SELECT * FROM file_upload_scans ORDER BY scanned_at_iso DESC LIMIT $1`,
          [limit]
        );
        return res.rows.map((r: any) => ({
          scanId: r.scan_id,
          allowed: Boolean(r.allowed),
          verdict: r.verdict,
          riskScore: Number(r.risk_score || 0),
          systemId: r.system_id,
          fileName: r.file_name,
          mimeType: r.mime_type,
          sizeBytes: Number(r.size_bytes || 0),
          sha256: r.sha256,
          md5: r.md5,
          uploaderEmail: r.uploader_email,
          uploaderName: r.uploader_name,
          uploaderRole: r.uploader_role,
          clientIp: r.client_ip,
          targetEndpoint: r.target_endpoint,
          scanDurationMs: Number(r.scan_duration_ms || 1),
          findings: r.findings_json ? JSON.parse(r.findings_json) : [],
          scannedAtWat: r.scanned_at_wat,
          scannedAtIso: r.scanned_at_iso,
        }));
      } catch (e) {}
    }
    return [];
  }

  // ===================== PERSISTENT SOC CASES & DECEPTION EVENTS (POSTGRES) =====================
  public async upsertSocCase(socCase: any): Promise<void> {
    if (this.isPostgresConnected && this.pgPool && socCase?.id) {
      try {
        await this.pgPool.query(
          `INSERT INTO soc_cases (id, payload_json, updated_at)
           VALUES ($1, $2, CURRENT_TIMESTAMP)
           ON CONFLICT (id) DO UPDATE SET payload_json = EXCLUDED.payload_json, updated_at = CURRENT_TIMESTAMP`,
          [String(socCase.id).slice(0, 64), JSON.stringify(socCase)]
        );
      } catch (e) {}
    }
  }

  public async getPersistedSocCases(limit = 100): Promise<any[]> {
    if (this.isPostgresConnected && this.pgPool) {
      try {
        const res = await this.pgPool.query(
          `SELECT payload_json FROM soc_cases ORDER BY updated_at DESC LIMIT $1`,
          [limit]
        );
        return res.rows
          .map((r: any) => {
            try {
              return JSON.parse(r.payload_json);
            } catch {
              return null;
            }
          })
          .filter(Boolean);
      } catch (e) {}
    }
    return [];
  }

  public async saveDeceptionEvent(id: string, eventType: string, payload: any): Promise<void> {
    if (this.isPostgresConnected && this.pgPool) {
      try {
        await this.pgPool.query(
          `INSERT INTO zero_trust_deception_events (id, event_type, payload_json, created_at)
           VALUES ($1, $2, $3, CURRENT_TIMESTAMP)
           ON CONFLICT (id) DO NOTHING`,
          [String(id).slice(0, 64), String(eventType).slice(0, 64), JSON.stringify(payload)]
        );
      } catch (e) {}
    }
  }

  public async getPersistedDeceptionEvents(eventType?: string, limit = 50): Promise<any[]> {
    if (this.isPostgresConnected && this.pgPool) {
      try {
        const res = eventType
          ? await this.pgPool.query(
              `SELECT payload_json FROM zero_trust_deception_events WHERE event_type = $1 ORDER BY created_at DESC LIMIT $2`,
              [eventType, limit]
            )
          : await this.pgPool.query(
              `SELECT payload_json FROM zero_trust_deception_events ORDER BY created_at DESC LIMIT $1`,
              [limit]
            );
        return res.rows
          .map((r: any) => {
            try {
              return JSON.parse(r.payload_json);
            } catch {
              return null;
            }
          })
          .filter(Boolean);
      } catch (e) {}
    }
    return [];
  }

  // ===================== OVERVIEW COMPUTATION =====================
  public async getSystemHealthOverview(systemId?: string) {
    const probes = await this.getProbes(systemId);
    const incidents = await this.getIncidents({ systemId, limit: 100 });
    const queryMetrics = await this.getQueryMetrics(systemId, false, 100);

    const unresolvedIncidents = incidents.filter((i) => i.status === 'UNRESOLVED');
    const criticalIncidents = unresolvedIncidents.filter((i) => i.severity === 'CRITICAL').length;
    const highIncidents = unresolvedIncidents.filter((i) => i.severity === 'HIGH').length;
    const medIncidents = unresolvedIncidents.filter((i) => i.severity === 'MEDIUM').length;

    let healthScore = 100;
    const downProbes = probes.filter((p) => p.last_status === 'DOWN').length;
    const degradedProbes = probes.filter((p) => p.last_status === 'DEGRADED').length;
    healthScore -= downProbes * 25;
    healthScore -= degradedProbes * 10;
    healthScore -= criticalIncidents * 15;
    healthScore -= highIncidents * 5;
    healthScore -= medIncidents * 2;
    const slowQueries = queryMetrics.filter((q) => q.duration_ms > 200).length;
    if (slowQueries > 5) healthScore -= 5;
    if (healthScore < 0) healthScore = 0;

    const avgTtfb = probes.length > 0
      ? probes.reduce((acc, p) => acc + (p.last_ttfb_ms || 0), 0) / probes.length
      : 0;

    let threatLevel: 'NORMAL' | 'ELEVATED' | 'SEVERE' | 'CRITICAL' = 'NORMAL';
    if (criticalIncidents > 0 || unresolvedIncidents.length > 10) {
      threatLevel = 'CRITICAL';
    } else if (highIncidents > 0 || unresolvedIncidents.length > 5) {
      threatLevel = 'SEVERE';
    } else if (unresolvedIncidents.length > 0) {
      threatLevel = 'ELEVATED';
    }

    return {
      systemId: systemId || 'ALL_SYSTEMS',
      healthScore: Math.round(healthScore),
      threatLevel,
      probesCount: probes.length,
      probesHealthy: probes.filter((p) => p.last_status === 'HEALTHY').length,
      probesDegraded: degradedProbes,
      probesDown: downProbes,
      avgTtfbMs: Math.round(avgTtfb * 10) / 10,
      totalIncidents: incidents.length,
      unresolvedIncidents: unresolvedIncidents.length,
      criticalIncidents,
      highIncidents,
      slowQueriesCount: slowQueries,
      activeTenantsCount: (await this.getAllTenants()).length,
      timestampWat: getWATFormattedDate(),
    };
  }
}

export const db = new DatabaseManager();
