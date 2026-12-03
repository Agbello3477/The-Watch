import { Router, Request, Response } from 'express';
import { REGISTERED_TENANTS } from '../config/index.js';
import { db } from '../db/database.js';
import { authenticateUser, AuthenticatedUserRequest } from '../middleware/user-auth.js';

export const tenantsRouter = Router();
tenantsRouter.use(authenticateUser);

/**
 * GET /api/v1/tenants
 * Returns registered tenants. Raw apiKey & apiSecret are visible ONLY to SUPER_ADMIN.
 */
tenantsRouter.get('/', async (req: AuthenticatedUserRequest, res: Response) => {
  const isSuperAdmin = req.user?.role === 'SUPER_ADMIN';
  const tenants = Object.values(REGISTERED_TENANTS).map((t) => ({
    systemId: t.systemId,
    name: t.name,
    description: t.description,
    primaryContact: t.primaryContact,
    enabled: t.enabled,
    apiKey: isSuperAdmin ? t.apiKey : `${t.apiKey.slice(0, 8)}•••••••• (SUPER_ADMIN_ONLY)`,
    apiSecret: isSuperAdmin ? t.apiSecret : '•••••••• (SUPER_ADMIN_ONLY)',
  }));
  res.json({ tenants });
});

/**
 * GET /api/v1/tenants/:systemId/connection-status
 * Returns whether The Watch has received any telemetry from this system recently
 */
tenantsRouter.get('/:systemId/connection-status', async (req: Request, res: Response) => {
  const { systemId } = req.params;
  const logs = await db.getRecentTelemetryLogs(systemId, 5);
  const lastSeen = logs.length > 0 ? logs[0].created_at : null;
  const isConnected = logs.length > 0;

  // Calculate minutes since last ping
  let minutesSinceLastPing: number | null = null;
  if (lastSeen) {
    minutesSinceLastPing = Math.floor((Date.now() - new Date(lastSeen).getTime()) / 60000);
  }

  res.json({
    systemId,
    isConnected,
    lastSeen,
    minutesSinceLastPing,
    recentRequestCount: logs.length,
    status: isConnected
      ? minutesSinceLastPing !== null && minutesSinceLastPing < 2 ? 'LIVE' : 'STALE'
      : 'DISCONNECTED',
    message: isConnected
      ? `Receiving telemetry from ${systemId}. Last ping ${minutesSinceLastPing}m ago.`
      : `No telemetry received from ${systemId}. Install the Sentinel Agent in your HRMS.`,
  });
});

/**
 * GET /api/v1/tenants/:systemId/sdk-config
 * Returns the exact configuration snippet the HRMS developer needs to paste
 */
tenantsRouter.get('/:systemId/sdk-config', (req: AuthenticatedUserRequest, res: Response) => {
  const { systemId } = req.params;
  const tenant = REGISTERED_TENANTS[systemId];
  const isSuperAdmin = req.user?.role === 'SUPER_ADMIN';

  if (!tenant) {
    res.status(404).json({ error: 'SYSTEM_NOT_REGISTERED', message: `System '${systemId}' is not registered in The Watch.` });
    return;
  }

  const host = req.get('x-forwarded-host') || req.get('host');
  const proto = req.get('x-forwarded-proto') || (req.secure ? 'https' : req.protocol);
  const requestUrl = host ? `${proto}://${host}` : `http://localhost:${process.env.PORT || 4000}`;
  const watchUrl = process.env.THE_WATCH_PUBLIC_URL 
    || process.env.RENDER_EXTERNAL_URL 
    || requestUrl;

  const visibleKey = isSuperAdmin ? tenant.apiKey : 'REDACTED_SUPER_ADMIN_ONLY';
  const visibleSecret = isSuperAdmin ? tenant.apiSecret : 'REDACTED_SUPER_ADMIN_ONLY';

  res.json({
    systemId,
    name: tenant.name,
    ingestUrl: `${watchUrl}/api/v1/telemetry/ingest`,
    blocklistSyncUrl: `${watchUrl}/api/v1/soc/blocklist/active-ips`,
    xTelemetryKey: visibleKey,
    xTelemetrySecret: visibleSecret,
    instructions: [
      '1. Install the sentinel-agent middleware in your HRMS Express app (enforces permanent IP blocklist + ships telemetry)',
      `2. Set environment variable: THE_WATCH_URL=${watchUrl}`,
      `3. Set environment variable: THE_WATCH_API_KEY=${visibleKey}`,
      '4. Import and mount BEFORE all routes: app.use(sentinelAgent)',
      '5. Any IP blocked by The Watch is immediately denied access (HTTP 403) on both NOUN-HRMS and The Watch until unlocked by The Watch Super Admin.',
    ],
    envSnippet: `THE_WATCH_URL=${watchUrl}\nTHE_WATCH_API_KEY=${visibleKey}\nTHE_WATCH_SYSTEM_ID=${systemId}`,
    curlTest: `curl -X POST ${watchUrl}/api/v1/telemetry/ingest \\\n  -H "Content-Type: application/json" \\\n  -H "X-Telemetry-Key: ${visibleKey}" \\\n  -d '{"method":"GET","path":"/api/health","statusCode":200,"latencyMs":42,"clientIp":"127.0.0.1"}'`,
  });
});
