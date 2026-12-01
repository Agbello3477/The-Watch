import { db, getWATFormattedDate } from '../db/database';
import { heuristicEngine } from '../threat/heuristic-engine';
import { ddosDetector } from '../threat/ddos-detector';
import { geoIPService } from '../threat/geoip-service';
import { advisorService } from '../advisor/advisor-service';
import { notificationDispatcher } from '../alerts/notification-dispatcher';
import { socEngine } from '../soc/soc-engine';
import { realtimeAlertHub } from '../alerts/realtime-alert-hub';
import { zeekEngine } from '../zeek/zeek-engine';

export interface TelemetryPayload {
  systemId: string;
  method: string;
  path: string;
  statusCode: number;
  latencyMs: number;
  clientIp: string;
  payloadSnippet?: string;
  userAgent?: string;
  queryLatencyMs?: number;
  queryText?: string;
  errorMessage?: string;
  timestamp?: string;
  direction?: 'INBOUND_REQ' | 'OUTBOUND_RES' | 'INBOUND_AND_OUTBOUND';
  protocol?: string;
  source?: string;
  responseBytes?: number;
}

export class IngestQueue {
  private queue: TelemetryPayload[] = [];
  private isProcessing = false;
  private ingestStats: Map<string, { totalReceived: number; lastReceivedAt: string; lastPath: string; lastClientIp: string }> = new Map();

  public getIngestStats(): Record<string, { totalReceived: number; lastReceivedAt: string; lastPath: string; lastClientIp: string }> {
    const out: Record<string, { totalReceived: number; lastReceivedAt: string; lastPath: string; lastClientIp: string }> = {};
    for (const [k, v] of this.ingestStats.entries()) {
      out[k] = v;
    }
    return out;
  }

  /**
   * Pushes telemetry item to queue with zero delay
   */
  public enqueue(item: TelemetryPayload | TelemetryPayload[]): void {
    if (Array.isArray(item)) {
      this.queue.push(...item);
    } else {
      this.queue.push(item);
    }

    // Trigger non-blocking worker tick
    setImmediate(() => {
      this.processQueue();
    });
  }

  private async processQueue(): Promise<void> {
    if (this.isProcessing || this.queue.length === 0) return;
    this.isProcessing = true;

    while (this.queue.length > 0) {
      const item = this.queue.shift();
      if (!item) continue;

      try {
        await this.processItem(item);
      } catch (err: any) {
        console.error('[IngestQueue] Failed to process telemetry item:', err.message);
      }
    }

    this.isProcessing = false;
  }

  public async processItem(item: TelemetryPayload): Promise<void> {
    const {
      method,
      path,
      statusCode,
      latencyMs,
      clientIp,
      payloadSnippet,
      userAgent,
      queryLatencyMs,
      queryText,
      errorMessage,
      timestamp,
      direction,
      protocol,
      source,
      responseBytes,
    } = item;
    const systemId = db.normalizeSystemId(item.systemId);
    const createdAt = timestamp || new Date().toISOString();

    const prevStats = this.ingestStats.get(systemId);
    this.ingestStats.set(systemId, {
      totalReceived: (prevStats?.totalReceived || 0) + 1,
      lastReceivedAt: createdAt,
      lastPath: path || '/',
      lastClientIp: clientIp || '127.0.0.1',
    });

    // 0. Pre-evaluate heuristic threat signature so packet capture logs exact verdict
    const preThreatMatch = heuristicEngine.evaluate({
      method,
      path,
      payload: payloadSnippet,
      userAgent,
      clientIp,
    });

    // Active SOC Firewall check: Log firewall drop if IP is blacklisted, and return early for non-exploit traffic
    if (socEngine.isIpBlocked(clientIp)) {
      socEngine.recordBlockedRequest(clientIp);
      const blockedLog = {
        id: `tel-blocked-${Date.now()}-${Math.random().toString(36).substr(2, 6)}`,
        system_id: systemId,
        method: method || 'GET',
        path: path || '/',
        status_code: 403,
        latency_ms: 1,
        client_ip: clientIp,
        payload_snippet: preThreatMatch.detected
          ? `[BLOCKED_BY_SOC_FIREWALL | ${preThreatMatch.threatClassification}] ${payloadSnippet || path}`
          : `[BLOCKED_BY_SOC_FIREWALL] Dropped request from quarantined IP`,
        user_agent: userAgent,
        headers_json: JSON.stringify({
          verdict: 'MALICIOUS_BLOCKED',
          threatClassification: preThreatMatch.detected
            ? preThreatMatch.threatClassification
            : 'Quarantined IP Firewall Drop',
          direction: direction || 'INBOUND_REQ',
          protocol: protocol || 'HTTPS/TLSv1.3',
          source: source || 'SENTINEL_AGENT',
          sourcePort: 49152 + Math.floor(Math.random() * 15000),
          destIp: `10.20.1.55 (${systemId})`,
          destPort: 443,
          lengthBytes: 420 + (payloadSnippet ? payloadSnippet.length : 0),
        }),
        created_at: createdAt,
      };
      await db.saveTelemetryLog(blockedLog);
      zeekEngine.ingestTelemetryLog(blockedLog);
      if (!preThreatMatch.detected && queryLatencyMs === undefined && !queryText) {
        return;
      }
    }

    const packetVerdict = preThreatMatch.detected
      ? 'MALICIOUS_BLOCKED'
      : (statusCode || 200) >= 400
      ? 'UNSUCCESSFUL'
      : 'ALLOWED_HEALTHY';

    // 1. Save standard telemetry log with Wireshark packet dissection metadata
    const savedLog = {
      id: `tel-${Date.now()}-${Math.random().toString(36).substr(2, 6)}`,
      system_id: systemId,
      method: method || 'GET',
      path: path || '/',
      status_code: preThreatMatch.detected ? 403 : statusCode || 200,
      latency_ms: latencyMs || 10,
      client_ip: clientIp || '127.0.0.1',
      payload_snippet: preThreatMatch.detected
        ? `[MALICIOUS_SIGNATURE: ${preThreatMatch.threatClassification}] ${payloadSnippet || path}`
        : payloadSnippet,
      user_agent: userAgent,
      headers_json: JSON.stringify({
        verdict: packetVerdict,
        threatClassification: preThreatMatch.detected ? preThreatMatch.threatClassification : undefined,
        direction: direction || (packetVerdict === 'MALICIOUS_BLOCKED' ? 'INBOUND_REQ' : 'INBOUND_AND_OUTBOUND'),
        protocol: protocol || 'HTTPS/TLSv1.3',
        source: source || 'SENTINEL_AGENT',
        sourcePort: 49152 + Math.floor(Math.random() * 15000),
        destIp: `10.20.1.55 (${systemId})`,
        destPort: 443,
        lengthBytes:
          responseBytes ||
          580 + (payloadSnippet ? payloadSnippet.length : 0) + ((statusCode || 200) < 400 ? 1240 : 220),
      }),
      created_at: createdAt,
    };
    await db.saveTelemetryLog(savedLog);
    zeekEngine.ingestTelemetryLog(savedLog);

    // 2. Track DB query metrics if reported
    if (queryLatencyMs !== undefined || queryText) {
      const isSlow = (queryLatencyMs || 0) > 200;
      await db.saveQueryMetric({
        id: `qm-${Date.now()}-${Math.random().toString(36).substr(2, 6)}`,
        system_id: systemId,
        query_text: queryText || 'SELECT * FROM records WHERE tenant_id = $1',
        duration_ms: queryLatencyMs || 50,
        pool_active_connections: isSlow ? 18 : 3,
        pool_idle_connections: isSlow ? 1 : 12,
        pool_waiting_queries: isSlow ? 8 : 0,
        exceeded_threshold: isSlow,
        created_at: new Date().toISOString(),
      });

      if (isSlow) {
        const diagnosis = advisorService.diagnose({
          queryDurationMs: queryLatencyMs,
          systemId,
        });

        if (diagnosis) {
          const incident = {
            id: `inc-query-${Date.now()}-${Math.random().toString(36).substr(2, 4)}`,
            system_id: systemId,
            incident_type: 'DATABASE_QUERY_REGRESSION',
            threat_classification: diagnosis.patternName,
            severity: diagnosis.severity,
            offending_ip: clientIp || '127.0.0.1',
            geo_country: 'Nigeria',
            geo_region: 'Abuja (FCT)',
            geo_city: 'Jabi - NOUN HQ',
            geo_lat: 9.0765,
            geo_lng: 7.3986,
            asn: 'AS37075',
            isp: 'Internal Campus Infrastructure',
            is_proxy_or_vpn: false,
            target_endpoint: path,
            http_method: method,
            captured_payload: queryText || `Query latency ${queryLatencyMs}ms`,
            status: 'UNRESOLVED' as const,
            mitigation_blueprint: diagnosis.codePatch,
            remediation_summary: diagnosis.incidentSummary,
            created_at_wat: getWATFormattedDate(),
          };

          await db.saveIncident(incident);
          await notificationDispatcher.dispatchIncidentAlert(incident);
          realtimeAlertHub.broadcastThreat(incident);
        }
      }
    }

    // 3. Inspect for Threat Signatures (SQLi, XSS, Path Traversal)
    const threatMatch = heuristicEngine.evaluate({
      method,
      path,
      payload: payloadSnippet,
      userAgent,
      clientIp,
    });

    if (threatMatch.detected) {
      const geoProfile = await geoIPService.resolve(clientIp);

      const incident = {
        id: `inc-threat-${Date.now()}-${Math.random().toString(36).substr(2, 5)}`,
        system_id: systemId,
        incident_type: threatMatch.incidentType,
        threat_classification: threatMatch.threatClassification,
        severity: threatMatch.severity,
        offending_ip: clientIp,
        geo_country: geoProfile.country,
        geo_region: geoProfile.region,
        geo_city: geoProfile.city,
        geo_lat: geoProfile.latitude,
        geo_lng: geoProfile.longitude,
        asn: geoProfile.asn,
        isp: geoProfile.isp,
        is_proxy_or_vpn: geoProfile.isProxyOrVpn,
        target_endpoint: path,
        http_method: method,
        captured_payload: payloadSnippet || path,
        status: 'UNRESOLVED' as const,
        mitigation_blueprint: threatMatch.mitigationBlueprint,
        remediation_summary: threatMatch.remediationSummary,
        created_at_wat: getWATFormattedDate(),
      };

      await db.saveIncident(incident);
      await notificationDispatcher.dispatchIncidentAlert(incident);
      realtimeAlertHub.broadcastThreat(incident);

      // SOC Escalation: Create Case and execute automated quarantine
      socEngine.createCaseFromIncident({
        id: incident.id,
        systemId,
        threatClassification: incident.threat_classification,
        severity: incident.severity,
        offendingIp: clientIp,
        targetEndpoint: path,
        capturedPayload: incident.captured_payload,
      });

      if (!socEngine.isOperatorWhitelisted(clientIp)) {
        socEngine.blockIp({
          ip: clientIp,
          reason: `Automated SOC Quarantine: ${threatMatch.threatClassification} on ${systemId} (${path})`,
          threatClassification: threatMatch.threatClassification,
          systemId: 'NOUN-HRMS & THE-WATCH-SOC',
          blockedBy: 'The Watch Heuristic WAF Engine',
        });
      }

      return;
    }

    // 4. Inspect for DDoS & Credential Stuffing Anomaly
    const anomaly = await ddosDetector.trackAndInspect({
      clientIp,
      path,
      statusCode,
    });

    if (anomaly.isAnomaly) {
      const geoProfile = await geoIPService.resolve(clientIp);

      const incident = {
        id: `inc-anomaly-${Date.now()}-${Math.random().toString(36).substr(2, 5)}`,
        system_id: systemId,
        incident_type: anomaly.anomalyType,
        threat_classification: anomaly.anomalyType === 'DDOS_RATE_SPIKE' ? 'DDoS Volumetric Traffic Spike' : 'Credential Stuffing Brute Force',
        severity: anomaly.severity,
        offending_ip: clientIp,
        geo_country: geoProfile.country,
        geo_region: geoProfile.region,
        geo_city: geoProfile.city,
        geo_lat: geoProfile.latitude,
        geo_lng: geoProfile.longitude,
        asn: geoProfile.asn,
        isp: geoProfile.isp,
        is_proxy_or_vpn: geoProfile.isProxyOrVpn,
        target_endpoint: path,
        http_method: method,
        captured_payload: `Anomaly: ${anomaly.description}`,
        status: 'UNRESOLVED' as const,
        mitigation_blueprint: anomaly.mitigationBlueprint,
        remediation_summary: anomaly.description,
        created_at_wat: getWATFormattedDate(),
      };

      await db.saveIncident(incident);
      await notificationDispatcher.dispatchIncidentAlert(incident);
      realtimeAlertHub.broadcastThreat(incident);

      // SOC Escalation: Create Case & permanently block IP across both systems
      socEngine.createCaseFromIncident({
        id: incident.id,
        systemId,
        threatClassification: incident.threat_classification,
        severity: incident.severity,
        offendingIp: clientIp,
        targetEndpoint: path,
        capturedPayload: incident.captured_payload,
      });

      if (!socEngine.isOperatorWhitelisted(clientIp)) {
        socEngine.blockIp({
          ip: clientIp,
          reason: `Automated SOC Quarantine: ${incident.threat_classification} on ${systemId}`,
          threatClassification: incident.threat_classification,
          systemId: 'NOUN-HRMS & THE-WATCH-SOC',
          blockedBy: 'The Watch DDoS & Brute-Force Guard',
        });
      }

      return;
    }

    // 5. Inspect 5xx server errors for Self-Healing Advisor
    if (statusCode >= 500 || errorMessage) {
      const diagnosis = advisorService.diagnose({
        errorMessage: errorMessage || `HTTP ${statusCode} internal error on ${path}`,
        targetPath: path,
        systemId,
      });

      if (diagnosis) {
        const geoProfile = await geoIPService.resolve(clientIp);

        const incident = {
          id: `inc-err-${Date.now()}-${Math.random().toString(36).substr(2, 5)}`,
          system_id: systemId,
          incident_type: 'INFRASTRUCTURE_REGRESSION',
          threat_classification: diagnosis.patternName,
          severity: diagnosis.severity,
          offending_ip: clientIp,
          geo_country: geoProfile.country,
          geo_region: geoProfile.region,
          geo_city: geoProfile.city,
          geo_lat: geoProfile.latitude,
          geo_lng: geoProfile.longitude,
          asn: geoProfile.asn,
          isp: geoProfile.isp,
          is_proxy_or_vpn: false,
          target_endpoint: path,
          http_method: method,
          captured_payload: errorMessage || `5xx Server Error Trace on ${path}`,
          status: 'UNRESOLVED' as const,
          mitigation_blueprint: diagnosis.codePatch,
          remediation_summary: diagnosis.incidentSummary,
          created_at_wat: getWATFormattedDate(),
        };

        await db.saveIncident(incident);
        await notificationDispatcher.dispatchIncidentAlert(incident);
        realtimeAlertHub.broadcastThreat(incident);
      }
    }
  }
}

export const ingestQueue = new IngestQueue();
