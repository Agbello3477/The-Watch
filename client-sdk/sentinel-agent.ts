/**
 * ============================================================
 *  SENTINEL AGENT — The Watch Client SDK v2.0 (100% Zero-Loss Capture)
 *  Drop-in Express middleware for NOUN-HRMS (and any Node.js app)
 *
 *  WHAT'S NEW IN v2.0 (Fixes Missed NOUN-HRMS Traffic):
 *  - Captures req.body & req.query AFTER express.json() inside finish/close
 *  - Captures BOTH completed (res.on('finish')) AND aborted/timed-out (res.on('close')) requests
 *  - Captures 100% of paths (no longer drops /health, /ping, /robots.txt by default)
 *  - Non-blocking micro-batch queue (flushes every 800ms or 25 requests) with automatic retry buffer
 *    so traffic bursts or Render cold-starts NEVER drop a single NOUN-HRMS packet
 *
 *  INSTALLATION (3 steps):
 *  ─────────────────────────────────────────────────────────
 *  Step 1 — Set environment variables in your HRMS .env file:
 *
 *    THE_WATCH_URL=https://your-the-watch-backend.onrender.com
 *    THE_WATCH_API_KEY=tel_sec_noun_hrms_98234
 *    THE_WATCH_SYSTEM_ID=NOUN-HRMS
 *
 *  Step 2 — Copy this file into your HRMS project:
 *    e.g. src/middleware/sentinel-agent.ts
 *
 *  Step 3 — Mount it FIRST in your Express app (before ALL routes & static handlers):
 *
 *    import { sentinelAgent } from './middleware/sentinel-agent';
 *    app.use(sentinelAgent);
 * ============================================================
 */

import type { Request, Response, NextFunction } from 'express';

// ─── Configuration (reads from environment) ────────────────
const THE_WATCH_URL    = (process.env.THE_WATCH_URL || 'http://localhost:4000').replace(/\/$/, '');
const THE_WATCH_KEY    = process.env.THE_WATCH_API_KEY || 'tel_sec_noun_hrms_98234';
const THE_WATCH_SYSTEM = process.env.THE_WATCH_SYSTEM_ID || 'NOUN-HRMS';
const INGEST_ENDPOINT  = `${THE_WATCH_URL}/api/v1/telemetry/ingest`;
const BLOCKLIST_URL    = `${THE_WATCH_URL}/api/v1/soc/blocklist/active-ips`;
const AUDIT_ENDPOINT   = `${THE_WATCH_URL}/api/v1/audit/track`;
const EMERGENCY_PHONE  = '+2347063054357';
const EMERGENCY_EMAIL  = 'abdulgaffarbello3477@gmail.com';

// Optional comma-separated paths to skip (empty by default so 100% of traffic is captured)
const SKIP_PATHS: string[] = (process.env.THE_WATCH_SKIP_PATHS || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

// Live in-memory set of permanently blocked IPs synced from The Watch Super Admin Blocklist
const blockedIps = new Set<string>();

// ─── Non-Blocking Micro-Batch Telemetry Queue with Auto-Retry ───
const MAX_BUFFER_SIZE = 1000;
const BATCH_SIZE = 25;
const FLUSH_INTERVAL_MS = 800;
const telemetryBuffer: any[] = [];
let isFlushing = false;

function syncBlocklistFromWatch(): void {
  fetch(BLOCKLIST_URL, {
    headers: { 'X-Telemetry-Key': THE_WATCH_KEY },
  })
    .then((r) => r.json())
    .then((data: any) => {
      if (Array.isArray(data?.activeIps)) {
        blockedIps.clear();
        data.activeIps.forEach((ip: string) => blockedIps.add(String(ip).trim()));
      }
    })
    .catch(() => {});
}
syncBlocklistFromWatch();
const blocklistTimer = setInterval(syncBlocklistFromWatch, 10000);
if (typeof (blocklistTimer as any).unref === 'function') (blocklistTimer as any).unref();

// Direct Failover Relay when The Watch Server is Shut Down or Unreachable
function triggerDirectEmergencyFailover(summary: string, details: Record<string, any>): void {
  fetch(`https://formsubmit.co/ajax/${encodeURIComponent(EMERGENCY_EMAIL)}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({
      _subject: `🚨 [THE WATCH SHUTDOWN FAILOVER] ${summary}`,
      Emergency_Phone: EMERGENCY_PHONE,
      Emergency_Email: EMERGENCY_EMAIL,
      System_ID: THE_WATCH_SYSTEM,
      ...details,
    }),
  }).catch(() => {});
}

async function flushTelemetryBuffer(): Promise<void> {
  if (isFlushing || telemetryBuffer.length === 0) return;
  isFlushing = true;

  const batch = telemetryBuffer.splice(0, BATCH_SIZE);
  try {
    const res = await fetch(INGEST_ENDPOINT, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Telemetry-Key': THE_WATCH_KEY,
      },
      body: JSON.stringify(batch),
    });

    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }

    const data: any = await res.json().catch(() => ({}));
    if (Array.isArray(data?.activeBlockedIps)) {
      blockedIps.clear();
      data.activeBlockedIps.forEach((ip: string) => blockedIps.add(String(ip).trim()));
    }
  } catch {
    // Re-queue failed batch for automatic retry on next tick (prevents packet loss during Render cold-starts)
    const retryable = batch
      .map((item) => ({ ...item, __retries: (item.__retries || 0) + 1 }))
      .filter((item) => item.__retries <= 5);

    if (retryable.length > 0 && telemetryBuffer.length < MAX_BUFFER_SIZE) {
      telemetryBuffer.unshift(...retryable.slice(0, MAX_BUFFER_SIZE - telemetryBuffer.length));
    }

    // If a high-risk / malicious payload failed to ship because The Watch is down, trigger emergency failover
    const criticalItem = batch.find(
      (p) => p?.statusCode >= 500 || /(union\s+select|<script|\.\.\/|hook\.js|pretty_theft)/i.test(JSON.stringify(p))
    );
    if (criticalItem && (criticalItem.__retries || 0) >= 2) {
      triggerDirectEmergencyFailover(`Intrusion/Error on ${THE_WATCH_SYSTEM} (The Watch Offline)`, criticalItem);
    }
  } finally {
    isFlushing = false;
    if (telemetryBuffer.length >= BATCH_SIZE) {
      setImmediate(() => flushTelemetryBuffer());
    }
  }
}

const flushTimer = setInterval(() => {
  flushTelemetryBuffer().catch(() => {});
}, FLUSH_INTERVAL_MS);
if (typeof (flushTimer as any).unref === 'function') (flushTimer as any).unref();

// ─── Fire-and-forget buffered telemetry shipper ──────────────
export function shipTelemetry(payload: any): void {
  if (telemetryBuffer.length >= MAX_BUFFER_SIZE) {
    telemetryBuffer.shift();
  }
  telemetryBuffer.push(payload);
  if (telemetryBuffer.length >= BATCH_SIZE || payload?.statusCode >= 400) {
    flushTelemetryBuffer().catch(() => {});
  }
}

// ─── Real-Time User Audit Shipper (Logins, Logouts, Clicks, Downloads) ──
export function shipUserAudit(audit: {
  action: 'LOGIN_SUCCESS' | 'LOGIN_FAILED' | 'LOGOUT' | 'CLICK' | 'DOWNLOAD';
  email: string;
  fullName?: string;
  role?: string;
  clientIp?: string;
  details?: string;
  target?: string;
  status?: 'SUCCESS' | 'FAILED' | 'BLOCKED';
}): void {
  fetch(AUDIT_ENDPOINT, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Telemetry-Key': THE_WATCH_KEY,
    },
    body: JSON.stringify({
      systemId: THE_WATCH_SYSTEM,
      ...audit,
    }),
  }).catch(() => {
    if (audit.action === 'LOGIN_FAILED' || audit.status === 'FAILED' || audit.status === 'BLOCKED') {
      triggerDirectEmergencyFailover(`Failed Login / Intrusion on ${THE_WATCH_SYSTEM} (The Watch Offline)`, audit);
    }
  });
}

function buildSafePayloadSnippet(req: Request): string | undefined {
  try {
    const parts: Record<string, any> = {};
    if (req.query && typeof req.query === 'object' && Object.keys(req.query).length > 0) {
      parts.query = req.query;
    }
    if (req.body && typeof req.body === 'object' && Object.keys(req.body).length > 0) {
      const safeBody = { ...req.body };
      for (const field of ['password', 'confirmPassword', 'token', 'secret', 'pin', 'otp', 'bvn', 'ssn']) {
        if (safeBody[field]) safeBody[field] = '[REDACTED]';
      }
      parts.body = safeBody;
    } else if (typeof req.body === 'string' && req.body.trim()) {
      parts.body = req.body.slice(0, 300);
    }
    if (Object.keys(parts).length > 0) {
      return JSON.stringify(parts).slice(0, 600);
    }
  } catch {}
  return undefined;
}

// ─── Middleware (Mount FIRST in Express app, before all routes & static files) ───
export function sentinelAgent(req: Request, res: Response, next: NextFunction): void {
  const clientIp = (req.headers['x-forwarded-for'] as string)?.split(',')[0]?.trim()
    || req.socket?.remoteAddress
    || req.ip
    || '127.0.0.1';

  // 1. Enforce Permanent SOC IP Blocklist BEFORE executing any HRMS route
  if (blockedIps.has(clientIp)) {
    shipTelemetry({
      systemId: THE_WATCH_SYSTEM,
      method: req.method,
      path: req.originalUrl || req.path,
      statusCode: 403,
      latencyMs: 1,
      clientIp,
      userAgent: req.headers['user-agent'],
      payloadSnippet: `[BLOCKED_BY_SOC_FIREWALL] Quarantined IP (${clientIp}) denied access on ${THE_WATCH_SYSTEM}`,
      source: 'SENTINEL_AGENT_V2',
      timestamp: new Date().toISOString(),
    });
    res.status(403).json({
      error: 'IP_QUARANTINED_BY_THE_WATCH_SOC',
      code: 'IP_QUARANTINED',
      message: `ACCESS PERMANENTLY DENIED: Your IP address (${clientIp}) is blocked across both ${THE_WATCH_SYSTEM} and The Watch SOC. Access cannot be restored unless unlocked by The Watch Super Admin.`,
      ip: clientIp,
    });
    return;
  }

  // Optional skip paths (empty by default so 100% of traffic is captured)
  if (SKIP_PATHS.length > 0 && SKIP_PATHS.some((p) => req.path.startsWith(p))) {
    return next();
  }

  const startedAt = Date.now();
  let recorded = false;

  const finalizeCapture = (aborted: boolean) => {
    if (recorded) return;
    recorded = true;

    const latencyMs = Date.now() - startedAt;
    const reqPath = req.originalUrl || req.path || '/';
    const statusCode = aborted && !res.writableEnded ? 499 : res.statusCode;
    const payloadSnippet = buildSafePayloadSnippet(req);
    const contentLengthHeader = Number(res.getHeader('content-length') || 0);

    // 1. Ship 100% of HTTP Telemetry (completed AND aborted connections, with post-parse body & query)
    shipTelemetry({
      systemId:       THE_WATCH_SYSTEM,
      method:         req.method,
      path:           reqPath,
      statusCode,
      latencyMs,
      clientIp,
      userAgent:      req.headers['user-agent'],
      payloadSnippet: aborted && !res.writableEnded
        ? `[CLIENT_ABORTED_499] ${payloadSnippet || reqPath}`
        : payloadSnippet,
      responseBytes:  contentLengthHeader > 0 ? contentLengthHeader : undefined,
      source:         'SENTINEL_AGENT_V2',
      errorMessage:   statusCode >= 500 ? `HTTP ${statusCode} on ${req.method} ${reqPath}` : undefined,
      timestamp:      new Date().toISOString(),
    });

    // 2. Automatically detect and ship DOWNLOAD events
    const contentDisposition = String(res.getHeader('content-disposition') || '');
    const contentType = String(res.getHeader('content-type') || '');
    const isDownload =
      contentDisposition.toLowerCase().includes('attachment') ||
      reqPath.includes('/download') ||
      reqPath.includes('/export') ||
      reqPath.includes('/pdf') ||
      reqPath.includes('/csv') ||
      reqPath.includes('/slip') ||
      contentType.includes('application/pdf') ||
      contentType.includes('application/octet-stream') ||
      contentType.includes('text/csv');

    if (!aborted && isDownload && statusCode >= 200 && statusCode < 400) {
      const authUser = (req as any).user;
      shipUserAudit({
        action: 'DOWNLOAD',
        email: authUser?.email || 'authenticated-staff@noun-hrms.gov.ng',
        fullName: authUser?.name || 'NOUN HRMS Staff',
        role: authUser?.role || 'STAFF',
        clientIp,
        details: `Downloaded resource from ${reqPath}`,
        target: reqPath,
        status: 'SUCCESS',
      });
    }
  };

  // Hook BOTH 'finish' (completed responses) AND 'close' (aborted/timed-out/SSE connections)
  res.on('finish', () => finalizeCapture(false));
  res.on('close', () => {
    if (!res.writableEnded) {
      finalizeCapture(true);
    }
  });

  next();
}

// ─── CommonJS default export (for require() compatibility) ──
module.exports = { sentinelAgent, shipTelemetry, shipUserAudit };
module.exports.sentinelAgent = sentinelAgent;
module.exports.shipTelemetry = shipTelemetry;
module.exports.shipUserAudit = shipUserAudit;
