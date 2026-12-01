import { Router, Request, Response } from 'express';
import { authenticateTenant, AuthenticatedTenantRequest } from '../middleware/tenant-auth';
import { ingestQueue, TelemetryPayload } from './ingest-queue';
import { socEngine } from '../soc/soc-engine';
import { db, getWATFormattedDate } from '../db/database';

export const httpIngestRouter = Router();

function extractForwardedIp(req: Request): string {
  const xff = req.headers['x-forwarded-for'];
  if (typeof xff === 'string' && xff.trim()) {
    return xff.split(',')[0].trim();
  }
  return req.socket?.remoteAddress || req.ip || '127.0.0.1';
}

function normalizeTelemetryItem(raw: any, tenantSystemId: string, req: Request): TelemetryPayload {
  const b = raw && typeof raw === 'object' ? raw : {};
  const fallbackIp = extractForwardedIp(req);

  const method = String(b.method || b.httpMethod || b.http_method || 'GET').toUpperCase();
  const path = String(b.path || b.originalUrl || b.original_url || b.url || b.endpoint || b.uri || '/');
  const statusCode = Number(b.statusCode ?? b.status_code ?? b.status ?? 200);
  const latencyMs = Number(b.latencyMs ?? b.latency_ms ?? b.durationMs ?? b.duration_ms ?? 10);
  const clientIp = String(b.clientIp || b.client_ip || b.ip || b.ipAddress || fallbackIp).split(',')[0].trim();
  const userAgent = b.userAgent || b.user_agent || (req.headers['user-agent'] as string) || undefined;

  let payloadSnippet = b.payloadSnippet ?? b.payload_snippet ?? b.payload ?? b.body;
  if (payloadSnippet && typeof payloadSnippet !== 'string') {
    try {
      payloadSnippet = JSON.stringify(payloadSnippet).slice(0, 1000);
    } catch {
      payloadSnippet = String(payloadSnippet).slice(0, 1000);
    }
  }

  return {
    systemId: db.normalizeSystemId(tenantSystemId),
    method,
    path,
    statusCode: Number.isFinite(statusCode) ? statusCode : 200,
    latencyMs: Number.isFinite(latencyMs) ? latencyMs : 10,
    clientIp: clientIp || '127.0.0.1',
    payloadSnippet: payloadSnippet ? String(payloadSnippet) : undefined,
    userAgent: userAgent ? String(userAgent) : undefined,
    queryLatencyMs: b.queryLatencyMs ?? b.query_latency_ms,
    queryText: b.queryText ?? b.query_text,
    errorMessage: b.errorMessage ?? b.error_message,
    timestamp: b.timestamp || b.created_at || new Date().toISOString(),
    direction: b.direction,
    protocol: b.protocol,
    source: b.source,
    responseBytes: b.responseBytes ?? b.response_bytes ?? b.lengthBytes,
  };
}

/**
 * Non-blocking HTTP Telemetry Ingest Gateway
 * Supports:
 * - Single JSON object { ... }
 * - Raw JSON array [ ... ]
 * - Wrapped batches { events: [...] } / { logs: [...] } / { packets: [...] } / { items: [...] } / { data: [...] }
 * - Browser navigator.sendBeacon() text/plain JSON payloads (with ?apiKey=...)
 * - Both camelCase and snake_case telemetry field names
 */
httpIngestRouter.post('/ingest', authenticateTenant, (req: AuthenticatedTenantRequest, res: Response) => {
  const tenant = req.tenant!;
  let body: any = req.body;

  // Support browser navigator.sendBeacon() sending text/plain JSON strings
  if (typeof body === 'string') {
    try {
      body = JSON.parse(body);
    } catch {
      res.status(400).json({ error: 'INVALID_PAYLOAD', message: 'Expected valid JSON telemetry payload.' });
      return;
    }
  }

  let rawItems: any[] = [];
  if (Array.isArray(body)) {
    rawItems = body;
  } else if (body && typeof body === 'object') {
    const batchArray = body.events || body.logs || body.packets || body.items || body.batch || body.data;
    if (Array.isArray(batchArray)) {
      rawItems = batchArray;
    } else {
      rawItems = [body];
    }
  } else {
    res.status(400).json({ error: 'INVALID_PAYLOAD', message: 'Expected JSON telemetry object or array.' });
    return;
  }

  const items: TelemetryPayload[] = rawItems.map((raw) =>
    normalizeTelemetryItem(raw, tenant.systemId, req)
  );

  // Non-blocking asynchronous enqueuing
  ingestQueue.enqueue(items);

  const activeBlockedIps = socEngine.getActiveBlockedIps();
  const quarantinedClients = items
    .map((i) => i.clientIp)
    .filter((ip) => socEngine.isIpBlocked(ip));

  // Return immediate 202 Accepted (<5ms) along with active blocked IPs for NOUN-HRMS enforcement
  res.status(202).json({
    status: 'ACCEPTED',
    systemId: tenant.systemId,
    receivedCount: items.length,
    activeBlockedIps,
    quarantinedClients,
    unlockPolicy: 'SUPER_ADMIN_ONLY',
    queuedAt: new Date().toISOString(),
  });
});

/**
 * Live Ingest Capture Diagnostics
 * Reports real-time packet intake counts per system so operators can verify 100% NOUN-HRMS capture
 */
httpIngestRouter.get('/ingest/status', async (_req: Request, res: Response) => {
  const recentHrms = await db.getRecentTelemetryLogs('NOUN-HRMS', 5);
  res.json({
    status: 'INGEST_GATEWAY_ONLINE',
    liveStats: ingestQueue.getIngestStats(),
    nounHrms: {
      recentCountSampled: recentHrms.length,
      lastCapturedAt: recentHrms[0]?.created_at || null,
      lastCapturedPath: recentHrms[0]?.path || null,
      lastCapturedMethod: recentHrms[0]?.method || null,
    },
    checkedAtWat: getWATFormattedDate(),
  });
});
