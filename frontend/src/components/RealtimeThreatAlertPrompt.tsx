import React, { useState, useEffect, useCallback, useRef } from 'react';
import {
  ShieldAlert,
  Flame,
  Volume2,
  VolumeX,
  X,
  CheckCircle2,
  ExternalLink,
  Radio,
  Clock,
  Database,
  Lock,
  Crosshair,
  Ban,
  Download,
  FileText,
  BellRing,
  MapPin,
  Smartphone,
  Mail,
  ShieldCheck,
} from 'lucide-react';
import { api, authStorage } from '../services/api';

export const EMERGENCY_PHONE = '+2347063054357';
export const EMERGENCY_EMAIL = 'abdulgaffarbello3477@gmail.com';

export interface LiveThreatAlert {
  id: string;
  systemId: string;
  incidentType: string;
  threatClassification: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  offendingIp: string;
  geoCountry?: string;
  geoRegion?: string;
  geoCity?: string;
  geoLat?: number;
  geoLng?: number;
  asn?: string;
  isp?: string;
  isProxyOrVpn?: boolean;
  targetEndpoint: string;
  httpMethod: string;
  capturedPayload: string;
  status: 'UNRESOLVED' | 'ACKNOWLEDGED' | 'RESOLVED';
  mitigationBlueprint?: string;
  remediationSummary?: string;
  reroutedToPhone?: string;
  reroutedToEmail?: string;
  timestampWat: string;
  timestampIso: string;
}

interface IpTraceResult {
  ip: string;
  tracedAtWat: string;
  isBlocked: boolean;
  profile: {
    ip: string;
    reverseDns: string;
    country: string;
    countryCode: string;
    region: string;
    city: string;
    postalCode: string;
    latitude: number;
    longitude: number;
    asn: string;
    isp: string;
    organization: string;
    isProxyOrVpn: boolean;
    isTorExitNode: boolean;
    threatRiskScore: number;
  };
  whois: {
    registry: string;
    cidr: string;
    netname: string;
    isp: string;
    organization: string;
    asn: string;
    abuseContact: string;
  };
  hops: Array<{
    hop: number;
    ip: string;
    hostname: string;
    location: string;
    asn: string;
    rttMs: number;
  }>;
  attackSummary: {
    totalIncidentsFromIp: number;
    totalAuditEventsFromIp: number;
  };
}

interface RealtimeThreatAlertPromptProps {
  isAuthenticated?: boolean;
  onViewWarRoom?: (alert: LiveThreatAlert) => void;
  onAlarmTriggered?: (alert: LiveThreatAlert) => void;
  onAlertNeutralized?: (alertId: string) => void;
}

// Persistent shared Web Audio Context + Sleep-Mode Keep-Alive Carrier
let sharedAudioCtx: AudioContext | null = null;
let keepAliveOscillator: OscillatorNode | null = null;

function getOrInitAudioContext(): AudioContext | null {
  try {
    const AudioContextClass = window.AudioContext || (window as any).webkitAudioContext;
    if (!AudioContextClass) return null;
    if (!sharedAudioCtx || sharedAudioCtx.state === 'closed') {
      sharedAudioCtx = new AudioContextClass();
    }
    if (sharedAudioCtx.state === 'suspended') {
      sharedAudioCtx.resume().catch(() => {});
    }

    // Start ultra-low sub-audible keep-alive carrier so the OS does not suspend the hardware audio channel during sleep/lock mode
    if (!keepAliveOscillator && sharedAudioCtx.state === 'running') {
      try {
        keepAliveOscillator = sharedAudioCtx.createOscillator();
        const silentGain = sharedAudioCtx.createGain();
        keepAliveOscillator.frequency.setValueAtTime(20, sharedAudioCtx.currentTime);
        silentGain.gain.setValueAtTime(0.00005, sharedAudioCtx.currentTime);
        keepAliveOscillator.connect(silentGain);
        silentGain.connect(sharedAudioCtx.destination);
        keepAliveOscillator.start();
      } catch {}
    }

    return sharedAudioCtx;
  } catch {
    return null;
  }
}

/**
 * High-Decibel Wake-Up Intrusion Klaxon Siren
 * Uses multi-oscillator sawtooth + square wave + dynamics compressor at maximum gain (0.98)
 * Designed to wake up a sleeping SOC operator even when the screen is locked or in standby mode.
 */
export function playWakeUpKlaxonCycle() {
  try {
    const ctx = getOrInitAudioContext();
    if (!ctx) return;

    if (ctx.state === 'suspended') {
      ctx.resume().catch(() => {});
    }

    const now = ctx.currentTime;

    // Dynamics Compressor to maximize perceived loudness without distortion
    const compressor = ctx.createDynamicsCompressor();
    compressor.threshold.setValueAtTime(-16, now);
    compressor.knee.setValueAtTime(0, now);
    compressor.ratio.setValueAtTime(20, now);
    compressor.attack.setValueAtTime(0.001, now);
    compressor.release.setValueAtTime(0.05, now);

    const masterGain = ctx.createGain();
    masterGain.gain.setValueAtTime(0.98, now);
    compressor.connect(masterGain);
    masterGain.connect(ctx.destination);

    // Oscillator 1: Piercing Emergency Air-Raid / Intrusion Klaxon Sweep (Sawtooth)
    const osc1 = ctx.createOscillator();
    const gain1 = ctx.createGain();
    osc1.type = 'sawtooth';
    osc1.frequency.setValueAtTime(740, now);
    osc1.frequency.linearRampToValueAtTime(1720, now + 0.45);
    osc1.frequency.linearRampToValueAtTime(740, now + 0.75);
    osc1.frequency.linearRampToValueAtTime(1860, now + 1.15);
    osc1.frequency.linearRampToValueAtTime(880, now + 1.35);

    gain1.gain.setValueAtTime(0.9, now);
    gain1.gain.setValueAtTime(0.9, now + 1.25);
    gain1.gain.exponentialRampToValueAtTime(0.01, now + 1.38);

    osc1.connect(gain1);
    gain1.connect(compressor);

    // Oscillator 2: Rapid High-Frequency Tactical Strobe Beep (Square wave)
    const osc2 = ctx.createOscillator();
    const gain2 = ctx.createGain();
    osc2.type = 'square';
    osc2.frequency.setValueAtTime(1480, now);
    osc2.frequency.setValueAtTime(988, now + 0.2);
    osc2.frequency.setValueAtTime(1760, now + 0.4);
    osc2.frequency.setValueAtTime(988, now + 0.6);
    osc2.frequency.setValueAtTime(1760, now + 0.8);
    osc2.frequency.setValueAtTime(1975, now + 1.0);

    gain2.gain.setValueAtTime(0.75, now);
    gain2.gain.setValueAtTime(0.75, now + 1.25);
    gain2.gain.exponentialRampToValueAtTime(0.01, now + 1.38);

    osc2.connect(gain2);
    gain2.connect(compressor);

    // Oscillator 3: Deep Low-Mid Horn Resonance (Triangle wave)
    const osc3 = ctx.createOscillator();
    const gain3 = ctx.createGain();
    osc3.type = 'triangle';
    osc3.frequency.setValueAtTime(440, now);
    osc3.frequency.linearRampToValueAtTime(880, now + 0.45);
    osc3.frequency.linearRampToValueAtTime(440, now + 0.75);
    osc3.frequency.linearRampToValueAtTime(932, now + 1.15);

    gain3.gain.setValueAtTime(0.8, now);
    gain3.gain.exponentialRampToValueAtTime(0.01, now + 1.38);

    osc3.connect(gain3);
    gain3.connect(compressor);

    osc1.start(now);
    osc2.start(now);
    osc3.start(now);

    osc1.stop(now + 1.4);
    osc2.stop(now + 1.4);
    osc3.stop(now + 1.4);
  } catch (err) {
    console.debug('[WakeUpSiren] Audio playback error:', err);
  }
}

/**
 * Spoken Voice Intrusion Announcement via Web Speech Synthesis
 */
function speakIntrusionVoiceAlert(alert: LiveThreatAlert) {
  try {
    if (!('speechSynthesis' in window)) return;
    window.speechSynthesis.cancel();
    const origin = [alert.geoCity, alert.geoCountry].filter(Boolean).join(', ') || 'Unknown Location';
    const text = `Emergency Security Alert! Intrusion attempt detected on ${alert.systemId}. Attack type: ${alert.threatClassification}. Originating from ${origin}, IP address ${alert.offendingIp}. Alert also routed to phone ${EMERGENCY_PHONE} and email.`;
    const utterance = new SpeechSynthesisUtterance(text);
    utterance.volume = 1.0;
    utterance.rate = 1.02;
    utterance.pitch = 1.05;
    window.speechSynthesis.speak(utterance);
  } catch {}
}

function stopVoiceAlert() {
  try {
    if ('speechSynthesis' in window) {
      window.speechSynthesis.cancel();
    }
  } catch {}
}

// Emergency flashing favicon data URI (Red Siren Beacon)
const EMERGENCY_SIREN_FAVICON =
  "data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><circle cx='50' cy='50' r='48' fill='%23ef4444'/><text y='.88em' x='12' font-size='75'>🚨</text></svg>";
const DEFAULT_WATCH_TITLE =
  'The Watch | Observability & Threat Intelligence (Powered by MaSha Tech Innovations)';

/**
 * Triggers OS-level Desktop & Lock-Screen Notification with Vibration + Auto-Focus & Auto-Navigation
 * back to The Watch screen/tab.
 */
function triggerOsSleepNotification(
  alert: LiveThreatAlert,
  onAutoNavigate?: (alert: LiveThreatAlert) => void
) {
  try {
    // 1. Attempt immediate browser window/tab focus
    try {
      window.focus();
      if (window.top && window.top !== window) window.top.focus();
      if (window.parent && window.parent !== window) window.parent.focus();
    } catch {}

    // 2. Ask Service Worker (/sw-alarm.js) to focus the tab via WindowClient.focus() & show persistent action notification
    if ('serviceWorker' in navigator) {
      navigator.serviceWorker.ready
        .then((reg) => {
          if (reg.active) {
            reg.active.postMessage({
              type: 'TRIGGER_EMERGENCY_ALARM',
              alert,
            });
          }
        })
        .catch(() => {});
    }

    // 3. Native Notification with click-to-focus & auto-navigate handler
    if ('Notification' in window) {
      if (Notification.permission === 'granted') {
        const notif = new Notification(
          `🚨 INTRUSION ALERT [${alert.systemId}]: ${alert.threatClassification}`,
          {
            body: `Attacker IP: ${alert.offendingIp} (${alert.geoCity || 'Unknown'}, ${alert.geoCountry || 'Unknown'}) at ${alert.timestampWat}. Click to jump to The Watch SOC immediately.`,
            icon: '/logo.jpg',
            requireInteraction: true,
            tag: alert.id,
          }
        );
        notif.onclick = (e) => {
          try {
            e.preventDefault();
            window.focus();
            if (window.top && window.top !== window) window.top.focus();
            onAutoNavigate?.(alert);
            notif.close();
          } catch {}
        };
      } else if (Notification.permission !== 'denied') {
        Notification.requestPermission();
      }
    }
    if ('vibrate' in navigator) {
      navigator.vibrate([600, 200, 600, 200, 1000]);
    }
  } catch {}
}

export const RealtimeThreatAlertPrompt: React.FC<RealtimeThreatAlertPromptProps> = ({
  isAuthenticated = false,
  onViewWarRoom,
  onAlarmTriggered,
  onAlertNeutralized,
}) => {
  const [alerts, setAlerts] = useState<LiveThreatAlert[]>([]);
  const [isMuted, setIsMuted] = useState<boolean>(() => {
    return localStorage.getItem('the_watch_alert_sound_muted') === 'true';
  });
  const [isSirenRinging, setIsSirenRinging] = useState<boolean>(false);
  const [wakeLockActive, setWakeLockActive] = useState<boolean>(false);
  const [neutralizingIds, setNeutralizingIds] = useState<Set<string>>(new Set());
  const [neutralizedSuccessIds, setNeutralizedSuccessIds] = useState<Set<string>>(new Set());
  const [blockedIps, setBlockedIps] = useState<Set<string>>(new Set());
  const [isConnected, setIsConnected] = useState<boolean>(false);

  // Downloading & Rerouting Feedback States
  const [downloadingPdfId, setDownloadingPdfId] = useState<string | null>(null);
  const [downloadingCsvId, setDownloadingCsvId] = useState<string | null>(null);
  const [reroutingAlertId, setReroutingAlertId] = useState<string | null>(null);
  const [rerouteConfirmation, setRerouteConfirmation] = useState<Record<string, string>>({});

  // IP Trace state per alert ID
  const [tracingAlertId, setTracingAlertId] = useState<string | null>(null);
  const [traceResults, setTraceResults] = useState<Record<string, IpTraceResult>>({});

  const seenIdsRef = useRef<Set<string>>(new Set());
  const lastTimestampRef = useRef<string>(new Date().toISOString());
  const sirenLoopRef = useRef<any>(null);
  const voiceLoopRef = useRef<any>(null);
  const wakeLockSentinelRef = useRef<any>(null);
  const broadcastChannelRef = useRef<BroadcastChannel | null>(null);

  const onAlarmTriggeredRef = useRef(onAlarmTriggered);
  const onViewWarRoomRef = useRef(onViewWarRoom);
  useEffect(() => {
    onAlarmTriggeredRef.current = onAlarmTriggered;
    onViewWarRoomRef.current = onViewWarRoom;
  }, [onAlarmTriggered, onViewWarRoom]);

  const navigateToWatchScreen = useCallback((alert: LiveThreatAlert) => {
    try {
      window.focus();
      if (window.top && window.top !== window) window.top.focus();
    } catch {}
    if (onAlarmTriggeredRef.current) {
      onAlarmTriggeredRef.current(alert);
    } else if (onViewWarRoomRef.current) {
      onViewWarRoomRef.current(alert);
    }
    try {
      window.scrollTo({ top: 0, behavior: 'smooth' });
    } catch {}
  }, []);

  // Register Service Worker (/sw-alarm.js) & Cross-Tab BroadcastChannel for automatic tab/screen focus
  useEffect(() => {
    if ('serviceWorker' in navigator) {
      navigator.serviceWorker.register('/sw-alarm.js').catch(() => {});

      const handleSwMessage = (event: MessageEvent) => {
        if (event.data?.type === 'NAVIGATE_TO_WATCH_SOC') {
          try {
            window.focus();
          } catch {}
          if (event.data.alert) {
            navigateToWatchScreen(event.data.alert);
          } else if (alerts[0]) {
            navigateToWatchScreen(alerts[0]);
          }
        }
      };

      navigator.serviceWorker.addEventListener('message', handleSwMessage);
      return () => {
        navigator.serviceWorker.removeEventListener('message', handleSwMessage);
      };
    }
  }, [navigateToWatchScreen, alerts]);

  useEffect(() => {
    if (typeof BroadcastChannel !== 'undefined') {
      try {
        const channel = new BroadcastChannel('the_watch_soc_alarm_channel');
        broadcastChannelRef.current = channel;
        channel.onmessage = (event) => {
          if (event.data?.type === 'INTRUSION_ALARM_NAVIGATE' && event.data.alert) {
            navigateToWatchScreen(event.data.alert);
          }
        };
        return () => {
          channel.close();
          broadcastChannelRef.current = null;
        };
      } catch {}
    }
  }, [navigateToWatchScreen]);

  // Flash browser tab title & red siren favicon whenever an alarm is active so user immediately sees it across tabs
  useEffect(() => {
    const faviconEl = document.querySelector("link[rel*='icon']") as HTMLLinkElement | null;
    const originalFavicon = '/favicon.jpg';

    if (alerts.length === 0) {
      document.title = DEFAULT_WATCH_TITLE;
      if (faviconEl) faviconEl.href = originalFavicon;
      return;
    }

    const activeAlert = alerts[0];
    let toggle = false;
    const titleInterval = setInterval(() => {
      toggle = !toggle;
      document.title = toggle
        ? `🚨 [ALARM!] RETURN TO THE WATCH SOC (${activeAlert.systemId})`
        : `⚠️ ${activeAlert.threatClassification} — IP ${activeAlert.offendingIp}`;
      if (faviconEl) {
        faviconEl.href = toggle ? EMERGENCY_SIREN_FAVICON : originalFavicon;
      }
      // If user is on another tab/window while siren is ringing, continuously request focus
      if (document.hidden) {
        try {
          window.focus();
        } catch {}
      }
    }, 600);

    return () => {
      clearInterval(titleInterval);
      document.title = DEFAULT_WATCH_TITLE;
      if (faviconEl) faviconEl.href = originalFavicon;
    };
  }, [alerts]);

  // 1. Hardware Screen & Sleep Wake-Lock + Sleep/Shutdown Failover Listeners
  useEffect(() => {
    const requestWakeLock = async () => {
      try {
        if ('wakeLock' in navigator) {
          wakeLockSentinelRef.current = await (navigator as any).wakeLock.request('screen');
          setWakeLockActive(true);
          wakeLockSentinelRef.current.addEventListener('release', () => {
            setWakeLockActive(false);
          });
        }
      } catch {
        setWakeLockActive(false);
      }
    };

    requestWakeLock();

    const unlockAudioAndNotifications = () => {
      getOrInitAudioContext();
      if ('Notification' in window && Notification.permission === 'default') {
        Notification.requestPermission().catch(() => {});
      }
      if (!wakeLockSentinelRef.current) {
        requestWakeLock();
      }
    };

    window.addEventListener('click', unlockAudioAndNotifications, { passive: true });
    window.addEventListener('keydown', unlockAudioAndNotifications, { passive: true });

    // Detect when system enters sleep/standby mode or wakes up
    const handleVisibilityChange = () => {
      if (document.visibilityState === 'visible') {
        requestWakeLock();
        getOrInitAudioContext();
        api.rerouteAlertToMobileAndEmail({ reason: 'ONLINE_ACTIVE' }).catch(() => {});
      } else {
        // System screen locked or entering sleep mode -> activate automatic mobile/email failover
        api
          .rerouteAlertToMobileAndEmail({
            reason: 'SYSTEM_SLEEP_MODE',
            systemId: 'THE-WATCH-SOC & NOUN-HRMS',
            customMessage: `System entered sleep/standby mode. Active intrusion alerts automatically routed to ${EMERGENCY_PHONE} and ${EMERGENCY_EMAIL}.`,
          })
          .catch(() => {});
      }
    };

    // Detect when system/browser is shutting down or closing -> sendBeacon to reroute all alerts to phone & email
    const handleShutdownOrUnload = () => {
      try {
        const rawApiUrl = (import.meta as any).env?.VITE_API_URL || '';
        const API_BASE = rawApiUrl ? `${rawApiUrl.replace(/\/$/, '')}/api/v1` : '/api/v1';
        const payload = JSON.stringify({
          reason: 'SYSTEM_SHUTDOWN',
          systemId: 'THE-WATCH-SOC & NOUN-HRMS',
          customMessage: `System shutdown / session termination detected. All security intrusion alerts rerouted to ${EMERGENCY_PHONE} and ${EMERGENCY_EMAIL}.`,
        });
        if (navigator.sendBeacon) {
          const blob = new Blob([payload], { type: 'application/json' });
          navigator.sendBeacon(`${API_BASE}/threats/reroute-alert`, blob);
        }
      } catch {}
    };

    document.addEventListener('visibilitychange', handleVisibilityChange);
    window.addEventListener('beforeunload', handleShutdownOrUnload);
    window.addEventListener('pagehide', handleShutdownOrUnload);

    return () => {
      window.removeEventListener('click', unlockAudioAndNotifications);
      window.removeEventListener('keydown', unlockAudioAndNotifications);
      document.removeEventListener('visibilitychange', handleVisibilityChange);
      window.removeEventListener('beforeunload', handleShutdownOrUnload);
      window.removeEventListener('pagehide', handleShutdownOrUnload);
      if (wakeLockSentinelRef.current) {
        wakeLockSentinelRef.current.release().catch(() => {});
      }
    };
  }, []);

  // 2. Manage Continuous Wake-Up Siren Loop whenever there is an active un-silenced alert
  useEffect(() => {
    if (sirenLoopRef.current) {
      clearInterval(sirenLoopRef.current);
      sirenLoopRef.current = null;
    }
    if (voiceLoopRef.current) {
      clearInterval(voiceLoopRef.current);
      voiceLoopRef.current = null;
    }

    if (isSirenRinging && !isMuted && alerts.length > 0) {
      playWakeUpKlaxonCycle();
      speakIntrusionVoiceAlert(alerts[0]);
      triggerOsSleepNotification(alerts[0], navigateToWatchScreen);

      // Repeat piercing klaxon every 1.45 seconds continuously so the user wakes up even from sleep!
      sirenLoopRef.current = setInterval(() => {
        playWakeUpKlaxonCycle();
        if (document.hidden) {
          try {
            window.focus();
          } catch {}
        }
      }, 1450);

      // Repeat spoken voice warning every 14 seconds
      voiceLoopRef.current = setInterval(() => {
        if (alerts[0]) {
          speakIntrusionVoiceAlert(alerts[0]);
        }
      }, 14000);
    } else {
      stopVoiceAlert();
    }

    return () => {
      if (sirenLoopRef.current) clearInterval(sirenLoopRef.current);
      if (voiceLoopRef.current) clearInterval(voiceLoopRef.current);
    };
  }, [isSirenRinging, isMuted, alerts, navigateToWatchScreen]);

  const handleSilenceSiren = () => {
    setIsSirenRinging(false);
    stopVoiceAlert();
  };

  const handleToggleMute = () => {
    setIsMuted((prev) => {
      const next = !prev;
      localStorage.setItem('the_watch_alert_sound_muted', String(next));
      if (next) {
        stopVoiceAlert();
      }
      return next;
    });
  };

  const handleRerouteToPhoneAndEmail = async (alert: LiveThreatAlert, openWhatsApp = false) => {
    setReroutingAlertId(alert.id);
    try {
      await api.rerouteAlertToMobileAndEmail({
        reason: 'MANUAL_MOBILE_REROUTE',
        systemId: alert.systemId,
        incident: {
          id: alert.id,
          system_id: alert.systemId,
          threat_classification: alert.threatClassification,
          severity: alert.severity,
          offending_ip: alert.offendingIp,
          geo_city: alert.geoCity,
          geo_country: alert.geoCountry,
          asn: alert.asn,
          http_method: alert.httpMethod,
          target_endpoint: alert.targetEndpoint,
          captured_payload: alert.capturedPayload,
          created_at_wat: alert.timestampWat,
        },
      });

      const watTime = new Date().toLocaleTimeString('en-GB', { timeZone: 'Africa/Lagos' });
      setRerouteConfirmation((prev) => ({
        ...prev,
        [alert.id]: `✓ Dispatched to ${EMERGENCY_PHONE} & ${EMERGENCY_EMAIL} at ${watTime} WAT`,
      }));

      if (openWhatsApp) {
        const msg = encodeURIComponent(
          `🚨 *THE WATCH EMERGENCY INTRUSION ALERT*\n` +
            `*Target System:* ${alert.systemId}\n` +
            `*Attack Type:* ${alert.threatClassification} (${alert.incidentType})\n` +
            `*Severity:* ${alert.severity}\n` +
            `*Attacker IP:* ${alert.offendingIp}\n` +
            `*Origin:* ${alert.geoCity || 'Unknown'}, ${alert.geoCountry || 'Unknown'} (${alert.asn || 'AS0'})\n` +
            `*Endpoint:* ${alert.httpMethod} ${alert.targetEndpoint}\n` +
            `*Attempt Payload:* ${alert.capturedPayload}\n` +
            `*Time (WAT):* ${alert.timestampWat}`
        );
        window.open(`https://wa.me/2347063054357?text=${msg}`, '_blank');
      }
    } finally {
      setReroutingAlertId(null);
    }
  };

  const handleTestWakeUpSiren = () => {
    setIsMuted(false);
    localStorage.setItem('the_watch_alert_sound_muted', 'false');
    playWakeUpKlaxonCycle();

    const demoAlert: LiveThreatAlert = {
      id: `inc-wakeup-test-${Date.now()}`,
      systemId: 'NOUN-HRMS',
      incidentType: 'SQL_INJECTION',
      threatClassification: 'SQLi UNION-Based Payroll & Staff Dossier Exfiltration Attempt',
      severity: 'CRITICAL',
      offendingIp: '194.26.29.112',
      geoCountry: 'Russia',
      geoRegion: 'Moscow Oblast',
      geoCity: 'Moscow',
      geoLat: 55.7558,
      geoLng: 37.6173,
      asn: 'AS48693',
      isp: 'FastVDS Bulletproof Hosting Network',
      isProxyOrVpn: true,
      targetEndpoint: '/api/v1/payroll/export',
      httpMethod: 'POST',
      capturedPayload: `dept_id=1' UNION ALL SELECT staff_id, full_name, bvn, bank_account, net_pay FROM noun_staff_payroll WHERE '1'='1' --`,
      status: 'UNRESOLVED',
      mitigationBlueprint: 'iptables -I INPUT -s 194.26.29.112 -j DROP',
      remediationSummary: 'Critical SQL Injection attempt intercepted targeting NOUN HRMS payroll export endpoint.',
      reroutedToPhone: EMERGENCY_PHONE,
      reroutedToEmail: EMERGENCY_EMAIL,
      timestampWat: new Date().toLocaleString('en-GB', {
        timeZone: 'Africa/Lagos',
        dateStyle: 'full',
        timeStyle: 'long',
      }),
      timestampIso: new Date().toISOString(),
    };

    setAlerts((prev) => [demoAlert, ...prev.slice(0, 2)]);
    setIsSirenRinging(true);

    // Automatically navigate back to The Watch SOC screen/tab immediately
    navigateToWatchScreen(demoAlert);
    triggerOsSleepNotification(demoAlert, navigateToWatchScreen);
    try {
      broadcastChannelRef.current?.postMessage({
        type: 'INTRUSION_ALARM_NAVIGATE',
        alert: demoAlert,
      });
    } catch {}

    // Also dispatch failover notification to phone & email
    api
      .rerouteAlertToMobileAndEmail({
        reason: 'MANUAL_MOBILE_REROUTE',
        systemId: demoAlert.systemId,
        incident: {
          id: demoAlert.id,
          system_id: demoAlert.systemId,
          threat_classification: demoAlert.threatClassification,
          severity: demoAlert.severity,
          offending_ip: demoAlert.offendingIp,
          geo_city: demoAlert.geoCity,
          geo_country: demoAlert.geoCountry,
          asn: demoAlert.asn,
          http_method: demoAlert.httpMethod,
          target_endpoint: demoAlert.targetEndpoint,
          captured_payload: demoAlert.capturedPayload,
          created_at_wat: demoAlert.timestampWat,
        },
      })
      .catch(() => {});
  };

  const pushAlert = useCallback(
    (alert: LiveThreatAlert, fromBroadcast = false) => {
      // Never trigger an intrusion alarm on internal UI click audit logs
      if (String(alert.capturedPayload || '').startsWith('Clicked <')) return;
      if (seenIdsRef.current.has(alert.id)) return;
      seenIdsRef.current.add(alert.id);

      setAlerts((prev) => {
        const updated = [alert, ...prev.filter((a) => a.id !== alert.id)];
        return updated.slice(0, 3);
      });
      setIsSirenRinging(true);

      // Automatically navigate the user back to The Watch SOC screen/tab even if they are on another screen or tab
      navigateToWatchScreen(alert);
      triggerOsSleepNotification(alert, navigateToWatchScreen);

      if (!fromBroadcast) {
        try {
          broadcastChannelRef.current?.postMessage({
            type: 'INTRUSION_ALARM_NAVIGATE',
            alert,
          });
        } catch {}
      }
    },
    [navigateToWatchScreen]
  );

  // SSE Stream with Fallback Fast Polling (authenticated sessions only)
  useEffect(() => {
    const token = authStorage.getToken();
    if (!isAuthenticated || !token) {
      setIsConnected(false);
      return;
    }

    const rawApiUrl = (import.meta as any).env?.VITE_API_URL || '';
    const API_BASE = rawApiUrl ? `${rawApiUrl.replace(/\/$/, '')}/api/v1` : '/api/v1';

    let eventSource: EventSource | null = null;
    let pollInterval: any = null;

    const connectSSE = () => {
      try {
        const activeToken = authStorage.getToken();
        if (!activeToken) return;
        eventSource = new EventSource(`${API_BASE}/threats/stream?token=${encodeURIComponent(activeToken)}`);

        eventSource.onopen = () => {
          setIsConnected(true);
        };

        eventSource.addEventListener('threat-alert', (event: MessageEvent) => {
          try {
            const data: LiveThreatAlert = JSON.parse(event.data);
            if (data && data.status !== 'RESOLVED') {
              pushAlert(data);
              lastTimestampRef.current = data.timestampIso || new Date().toISOString();
            }
          } catch (e) {
            console.error('[SSE] Failed to parse threat-alert data:', e);
          }
        });

        eventSource.addEventListener('history', (event: MessageEvent) => {
          try {
            const history: LiveThreatAlert[] = JSON.parse(event.data);
            if (Array.isArray(history)) {
              history.forEach((h) => {
                if (h.status !== 'RESOLVED') {
                  seenIdsRef.current.add(h.id);
                }
              });
            }
          } catch (e) {
            console.error('[SSE] Failed to parse history:', e);
          }
        });

        eventSource.onerror = () => {
          setIsConnected(false);
        };
      } catch (err) {
        console.warn('[SSE] EventSource init failed, relying on HTTP polling:', err);
      }
    };

    const pollLiveAlerts = async () => {
      try {
        const token = authStorage.getToken();
        const res = await fetch(
          `${API_BASE}/threats/live-alerts?since=${encodeURIComponent(lastTimestampRef.current)}`,
          {
            headers: token ? { Authorization: `Bearer ${token}` } : {},
          }
        );
        if (res.ok) {
          const data = await res.json();
          if (Array.isArray(data.alerts)) {
            data.alerts.forEach((alert: LiveThreatAlert) => {
              if (alert.status !== 'RESOLVED') {
                pushAlert(alert);
                lastTimestampRef.current = alert.timestampIso || new Date().toISOString();
              }
            });
          }
        }
      } catch {}
    };

    connectSSE();
    pollInterval = setInterval(pollLiveAlerts, 3500);

    return () => {
      if (eventSource) eventSource.close();
      if (pollInterval) clearInterval(pollInterval);
    };
  }, [pushAlert, isAuthenticated]);

  const handleDismiss = (id: string) => {
    setAlerts((prev) => {
      const remaining = prev.filter((a) => a.id !== id);
      if (remaining.length === 0) {
        setIsSirenRinging(false);
        stopVoiceAlert();
      }
      return remaining;
    });
  };

  const handleTraceIp = async (alert: LiveThreatAlert) => {
    setTracingAlertId(alert.id);
    try {
      const res = await api.traceIp(alert.offendingIp);
      if (res && res.ip) {
        setTraceResults((prev) => ({ ...prev, [alert.id]: res }));
        if (res.isBlocked) {
          setBlockedIps((prev) => new Set(prev).add(alert.offendingIp));
        }
      }
    } catch (err) {
      console.error('[IntrusionAlert] Failed to trace IP:', err);
    } finally {
      setTracingAlertId(null);
    }
  };

  const handleBlockAndNeutralize = async (alert: LiveThreatAlert) => {
    setNeutralizingIds((prev) => new Set(prev).add(alert.id));
    setIsSirenRinging(false);
    stopVoiceAlert();

    try {
      await api.blockIp({
        ip: alert.offendingIp,
        reason: `Intrusion Blocked: ${alert.threatClassification} on ${alert.systemId} (${alert.targetEndpoint})`,
        threatClassification: alert.threatClassification,
        systemId: alert.systemId,
        durationHours: 720,
      });

      if (!alert.id.startsWith('inc-wakeup-test-')) {
        await api.updateIncidentStatus(alert.id, 'RESOLVED');
      }

      setBlockedIps((prev) => new Set(prev).add(alert.offendingIp));
      setNeutralizedSuccessIds((prev) => new Set(prev).add(alert.id));
      onAlertNeutralized?.(alert.id);
    } catch (err) {
      console.error('[RealtimeThreatPrompt] Threat neutralization failed:', err);
    } finally {
      setNeutralizingIds((prev) => {
        const next = new Set(prev);
        next.delete(alert.id);
        return next;
      });
    }
  };

  const handleDownloadIncidentPdf = async (alert: LiveThreatAlert) => {
    setDownloadingPdfId(alert.id);
    try {
      await api.downloadPdfReport({
        systemId: alert.systemId,
        incidentId: alert.id,
        incidentData: alert,
      });
    } finally {
      setTimeout(() => setDownloadingPdfId(null), 1000);
    }
  };

  const handleDownloadAuditCsv = async (alert: LiveThreatAlert) => {
    setDownloadingCsvId(alert.id);
    try {
      await api.downloadCsvReport(alert.systemId);
    } finally {
      setTimeout(() => setDownloadingCsvId(null), 1000);
    }
  };

  return (
    <>
      {/* Persistent Bottom-Right Wake-Up Siren & Sleep/Shutdown Failover Guard Bar */}
      <div className="fixed bottom-4 right-4 z-40 flex flex-wrap items-center gap-2 bg-slate-950/95 border border-rose-500/50 rounded-full px-3.5 py-1.5 shadow-xl shadow-rose-950/50 backdrop-blur-md">
        <span className="relative flex h-2.5 w-2.5">
          <span
            className={`animate-ping absolute inline-flex h-full w-full rounded-full opacity-75 ${
              isConnected ? 'bg-emerald-400' : 'bg-amber-400'
            }`}
          />
          <span
            className={`relative inline-flex rounded-full h-2.5 w-2.5 ${
              isConnected ? 'bg-emerald-500' : 'bg-amber-500'
            }`}
          />
        </span>
        <span className="text-[10px] font-mono font-bold text-emerald-300 hidden md:inline">
          SLEEP-GUARD {wakeLockActive ? 'LOCKED' : 'ARMED'} • FAILOVER: {EMERGENCY_PHONE}
        </span>
        <button
          onClick={handleToggleMute}
          className={`px-2 py-0.5 rounded-full text-[10px] font-mono font-bold flex items-center gap-1 transition cursor-pointer ${
            isMuted
              ? 'bg-rose-950 text-rose-300 border border-rose-700'
              : 'bg-emerald-950 text-emerald-300 border border-emerald-700'
          }`}
          title={isMuted ? 'Click to enable loud wake-up siren' : 'Loud wake-up siren is ARMED (including Sleep Mode)'}
        >
          {isMuted ? <VolumeX className="w-3 h-3" /> : <Volume2 className="w-3 h-3" />}
          <span>{isMuted ? 'SIREN MUTED' : 'SIREN ARMED'}</span>
        </button>
        <button
          onClick={handleTestWakeUpSiren}
          className="px-2.5 py-0.5 rounded-full text-[10px] font-mono font-bold bg-gradient-to-r from-rose-600 to-amber-600 hover:from-rose-500 hover:to-amber-500 text-white shadow-md shadow-rose-600/30 flex items-center gap-1 transition cursor-pointer"
          title="Trigger a test intrusion alert with the loud wake-up klaxon siren & mobile failover"
        >
          <BellRing className="w-3 h-3 animate-bounce" />
          <span>TEST WAKE-UP ALARM</span>
        </button>
      </div>

      {/* Emergency Intrusion & Hack Attempt Command Modal */}
      {alerts.length > 0 && (
        <div
          aria-live="assertive"
          className={`fixed inset-0 z-50 flex items-center justify-center p-2 sm:p-4 overflow-y-auto backdrop-blur-md transition-colors duration-300 ${
            isSirenRinging && !isMuted
              ? 'bg-rose-950/75 animate-pulse'
              : 'bg-slate-950/85'
          }`}
        >
          <div className="w-full max-w-3xl space-y-4 my-auto max-h-[94vh] overflow-y-auto pr-1">
            {alerts.map((alert) => {
              const isCritical = alert.severity === 'CRITICAL';
              const isNeutralizing = neutralizingIds.has(alert.id);
              const isNeutralized = neutralizedSuccessIds.has(alert.id);
              const isIpBlocked = blockedIps.has(alert.offendingIp) || isNeutralized;
              const traceData = traceResults[alert.id];
              const isTracing = tracingAlertId === alert.id;
              const isDownloadingPdf = downloadingPdfId === alert.id;
              const isDownloadingCsv = downloadingCsvId === alert.id;
              const isRerouting = reroutingAlertId === alert.id;

              const fullOriginLocation = [
                alert.geoCity || 'Unknown City',
                alert.geoRegion,
                alert.geoCountry || 'Unknown Country',
              ]
                .filter(Boolean)
                .join(', ');

              return (
                <div
                  key={alert.id}
                  className={`rounded-2xl border-2 shadow-2xl overflow-hidden transition-all ${
                    isNeutralized
                      ? 'bg-slate-950 border-emerald-500 shadow-emerald-950/80'
                      : isCritical
                      ? 'bg-slate-950 border-rose-500 shadow-rose-950/90'
                      : 'bg-slate-950 border-amber-500 shadow-amber-950/80'
                  }`}
                >
                  {/* Top Red-Alert Siren Banner */}
                  <div
                    className={`px-4 py-3 flex flex-wrap items-center justify-between gap-2 border-b ${
                      isNeutralized
                        ? 'bg-emerald-950/90 border-emerald-500/50 text-emerald-200'
                        : isCritical
                        ? 'bg-gradient-to-r from-rose-950 via-red-900 to-rose-950 border-rose-500/60 text-white'
                        : 'bg-amber-950/90 border-amber-500/50 text-amber-100'
                    }`}
                  >
                    <div className="flex items-center gap-2.5">
                      <div className="p-2 rounded-xl bg-rose-500/20 border border-rose-400/50">
                        <ShieldAlert className="w-6 h-6 text-rose-300 animate-bounce" />
                      </div>
                      <div>
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="text-xs sm:text-sm font-black tracking-wider font-mono uppercase">
                            {isNeutralized
                              ? '✓ INTRUSION BLOCKED & IP QUARANTINED'
                              : '🚨 EMERGENCY INTRUSION / HACK ATTEMPT DETECTED!'}
                          </span>
                          <span className="px-2 py-0.5 text-[10px] font-mono font-bold rounded bg-black/50 border border-white/20">
                            TARGET: {alert.systemId}
                          </span>
                          <span
                            className={`px-2 py-0.5 text-[10px] font-mono font-bold rounded ${
                              isCritical
                                ? 'bg-rose-500 text-slate-950'
                                : 'bg-amber-400 text-slate-950'
                            }`}
                          >
                            {alert.severity} SEVERITY
                          </span>
                        </div>
                        <div className="text-[11px] font-mono text-rose-200/90 mt-0.5">
                          Active 24/7 Threat Sentinel — Sleep-Mode Wake-Up Siren & Shutdown Mobile Failover Armed
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center gap-2">
                      {isSirenRinging && !isMuted && (
                        <button
                          onClick={handleSilenceSiren}
                          className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-400 hover:bg-amber-300 text-slate-950 font-mono font-extrabold text-xs shadow-lg cursor-pointer animate-bounce"
                        >
                          <VolumeX className="w-4 h-4" />
                          <span>SILENCE SIREN</span>
                        </button>
                      )}
                      <button
                        onClick={handleToggleMute}
                        title={isMuted ? 'Unmute Siren' : 'Mute Siren'}
                        className="p-1.5 rounded-lg bg-black/40 hover:bg-black/70 text-slate-200 border border-white/15 cursor-pointer"
                      >
                        {isMuted ? <VolumeX className="w-4 h-4" /> : <Volume2 className="w-4 h-4" />}
                      </button>
                      <button
                        onClick={() => handleDismiss(alert.id)}
                        title="Close Alert Window"
                        className="p-1.5 rounded-lg bg-black/40 hover:bg-black/70 text-slate-200 border border-white/15 cursor-pointer"
                      >
                        <X className="w-4 h-4" />
                      </button>
                    </div>
                  </div>

                  {/* Main Intrusion Forensic Body */}
                  <div className="p-4 sm:p-5 space-y-4">
                    {/* Sleep / Shutdown Phone & Email Failover Routing Banner */}
                    <div className="bg-emerald-950/60 border border-emerald-500/50 rounded-xl p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 font-mono text-xs">
                      <div className="space-y-0.5">
                        <div className="flex items-center gap-1.5 text-emerald-300 font-bold text-[11px]">
                          <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
                          <span>AUTO-FAILOVER & SLEEP/SHUTDOWN REROUTE ACTIVE:</span>
                        </div>
                        <div className="text-[11px] text-slate-200 flex flex-wrap items-center gap-x-3 gap-y-1">
                          <span className="flex items-center gap-1 text-amber-300 font-bold">
                            <Smartphone className="w-3.5 h-3.5" /> {EMERGENCY_PHONE}
                          </span>
                          <span className="flex items-center gap-1 text-cyan-300 font-bold">
                            <Mail className="w-3.5 h-3.5" /> {EMERGENCY_EMAIL}
                          </span>
                        </div>
                        {rerouteConfirmation[alert.id] && (
                          <div className="text-[10px] text-emerald-400 font-bold">
                            {rerouteConfirmation[alert.id]}
                          </div>
                        )}
                      </div>

                      <div className="flex items-center gap-1.5 shrink-0">
                        <button
                          onClick={() => handleRerouteToPhoneAndEmail(alert, true)}
                          disabled={isRerouting}
                          className="px-2.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-slate-950 font-bold text-[10px] flex items-center gap-1 shadow cursor-pointer transition"
                          title="Send immediately to +2347063054357 via SMS/WhatsApp & Email"
                        >
                          <Smartphone className="w-3.5 h-3.5" />
                          <span>{isRerouting ? 'ROUTING...' : 'ALERT PHONE (+2347063054357)'}</span>
                        </button>
                        <button
                          onClick={() => handleRerouteToPhoneAndEmail(alert, false)}
                          disabled={isRerouting}
                          className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 font-bold text-[10px] flex items-center gap-1 cursor-pointer transition"
                          title="Dispatch full forensic alert to abdulgaffarbello3477@gmail.com"
                        >
                          <Mail className="w-3.5 h-3.5" />
                          <span>SEND EMAIL</span>
                        </button>
                      </div>
                    </div>

                    {/* 1. Attack Type & Classification */}
                    <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                      <div>
                        <div className="text-[10px] font-mono uppercase text-rose-400 font-bold tracking-wider">
                          TYPE OF ATTACK / INTRUSION VECTOR
                        </div>
                        <div className="text-base sm:text-lg font-extrabold text-white flex items-center gap-2 mt-0.5">
                          <Flame className="w-5 h-5 text-rose-500 shrink-0" />
                          <span>{alert.threatClassification}</span>
                        </div>
                        <div className="text-xs font-mono text-cyan-400 mt-0.5">
                          Classification Code: <span className="font-bold">{alert.incidentType}</span> • Target Endpoint:{' '}
                          <span className="text-amber-300 font-bold">
                            {alert.httpMethod} {alert.targetEndpoint}
                          </span>
                        </div>
                      </div>

                      <div className="sm:text-right font-mono">
                        <div className="text-[10px] uppercase text-slate-400">FIREWALL STATUS</div>
                        {isIpBlocked ? (
                          <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-emerald-950 text-emerald-300 border border-emerald-700 text-xs font-bold mt-1">
                            <CheckCircle2 className="w-3.5 h-3.5" /> IP BLOCKED (403 DROP)
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-rose-950 text-rose-300 border border-rose-700 text-xs font-bold mt-1 animate-pulse">
                            <ShieldAlert className="w-3.5 h-3.5" /> ACTIVE INTRUSION ATTEMPT
                          </span>
                        )}
                      </div>
                    </div>

                    {/* 2. Key Forensics Grid: IP Address, Origin Location, Precise Date & Time, ISP/ASN */}
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 font-mono">
                      {/* Offending IP Address */}
                      <div className="bg-slate-900/80 border border-rose-500/40 rounded-xl p-3">
                        <div className="flex items-center justify-between text-[10px] text-rose-400 font-bold uppercase">
                          <span className="flex items-center gap-1">
                            <Lock className="w-3.5 h-3.5" /> ATTACKER IP ADDRESS
                          </span>
                          {alert.isProxyOrVpn && (
                            <span className="px-1.5 py-0.2 bg-rose-950 text-rose-300 border border-rose-700 rounded text-[9px]">
                              TOR / VPN PROXY
                            </span>
                          )}
                        </div>
                        <div className="text-lg font-black text-amber-300 tracking-wide mt-1">
                          {alert.offendingIp}
                        </div>
                        <div className="text-[11px] text-slate-400 mt-0.5 truncate">
                          ISP/ASN: {alert.asn || 'AS48693'} • {alert.isp || 'External Network'}
                        </div>
                      </div>

                      {/* Where the Attack is Originating */}
                      <div className="bg-slate-900/80 border border-cyan-500/40 rounded-xl p-3">
                        <div className="text-[10px] text-cyan-400 font-bold uppercase flex items-center gap-1">
                          <MapPin className="w-3.5 h-3.5" /> ATTACK ORIGIN LOCATION
                        </div>
                        <div className="text-sm sm:text-base font-bold text-white mt-1 truncate">
                          {fullOriginLocation}
                        </div>
                        <div className="text-[11px] text-slate-400 mt-0.5">
                          Coordinates: {alert.geoLat ?? 9.0765}° N, {alert.geoLng ?? 7.3986}° E
                        </div>
                      </div>

                      {/* Precise Date & Time of Attack (WAT) */}
                      <div className="bg-slate-900/80 border border-emerald-500/40 rounded-xl p-3">
                        <div className="text-[10px] text-emerald-400 font-bold uppercase flex items-center gap-1">
                          <Clock className="w-3.5 h-3.5" /> PRECISE DATE & TIME OF ATTACK (WAT)
                        </div>
                        <div className="text-xs sm:text-sm font-bold text-emerald-200 mt-1">
                          {alert.timestampWat}
                        </div>
                        <div className="text-[10px] text-slate-400 mt-0.5">
                          ISO Timestamp: {alert.timestampIso}
                        </div>
                      </div>

                      {/* Target System & Vector */}
                      <div className="bg-slate-900/80 border border-purple-500/40 rounded-xl p-3">
                        <div className="text-[10px] text-purple-400 font-bold uppercase flex items-center gap-1">
                          <Database className="w-3.5 h-3.5" /> TARGETED SYSTEM & ENDPOINT
                        </div>
                        <div className="text-xs sm:text-sm font-bold text-purple-200 mt-1 truncate">
                          {alert.systemId} → {alert.httpMethod} {alert.targetEndpoint}
                        </div>
                        <div className="text-[10px] text-slate-400 mt-0.5 truncate">
                          Incident ID: {alert.id}
                        </div>
                      </div>
                    </div>

                    {/* 3. The Attempt: Captured Malicious Payload / Signature */}
                    <div className="bg-black/80 border border-rose-900/80 rounded-xl p-3.5 font-mono">
                      <div className="flex items-center justify-between text-[10px] text-rose-400 font-bold uppercase mb-1.5">
                        <span>THE ATTEMPT (CAPTURED HACKER PAYLOAD / EXPLOIT SIGNATURE)</span>
                        <span className="text-slate-500">RAW PACKET INSPECTION</span>
                      </div>
                      <pre className="text-xs text-rose-200 whitespace-pre-wrap break-all bg-rose-950/30 p-2.5 rounded-lg border border-rose-900/50 max-h-28 overflow-y-auto">
                        {alert.capturedPayload || `${alert.httpMethod} ${alert.targetEndpoint}`}
                      </pre>
                    </div>

                    {/* 4. Live IP Trace Drawer (Expanded when user clicks "Trace IP") */}
                    {traceData && (
                      <div className="bg-slate-900/95 border border-cyan-500/60 rounded-xl p-4 space-y-3 font-mono animate-fadeIn">
                        <div className="flex items-center justify-between border-b border-slate-800 pb-2">
                          <div className="flex items-center gap-2 text-cyan-400 font-bold text-xs">
                            <Crosshair className="w-4 h-4 animate-spin" />
                            <span>DEEP IP FORENSIC TRACE & MULTI-HOP ROUTE: {traceData.ip}</span>
                          </div>
                          <span className="text-[10px] px-2 py-0.5 rounded bg-rose-950 text-rose-300 border border-rose-800 font-bold">
                            Risk Score: {traceData.profile.threatRiskScore}/100
                          </span>
                        </div>

                        <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-[11px] bg-slate-950 p-2.5 rounded-lg border border-slate-800">
                          <div>
                            <span className="text-slate-500 block text-[10px]">REVERSE DNS</span>
                            <span className="text-slate-200 font-bold break-all">{traceData.profile.reverseDns}</span>
                          </div>
                          <div>
                            <span className="text-slate-500 block text-[10px]">CIDR SUBNET & REGISTRY</span>
                            <span className="text-cyan-300 font-bold">{traceData.whois.cidr}</span>
                            <span className="text-slate-400 block text-[10px] truncate">{traceData.whois.registry}</span>
                          </div>
                          <div>
                            <span className="text-slate-500 block text-[10px]">ISP / ABUSE CONTACT</span>
                            <span className="text-amber-300 font-bold">{traceData.whois.abuseContact}</span>
                            <span className="text-slate-400 block text-[10px]">
                              Prior Attacks: {traceData.attackSummary.totalIncidentsFromIp}
                            </span>
                          </div>
                        </div>

                        <div className="space-y-1">
                          <div className="text-[10px] text-slate-400 uppercase font-bold">
                            Hop-by-Hop Packet Path (NOUN SOC Gateway → Attacker Host):
                          </div>
                          <div className="overflow-x-auto">
                            <table className="w-full text-left text-[11px]">
                              <thead className="text-slate-400 border-b border-slate-800">
                                <tr>
                                  <th className="py-1 pr-2">Hop</th>
                                  <th className="py-1 pr-2">Router IP</th>
                                  <th className="py-1 pr-2">Hostname</th>
                                  <th className="py-1 pr-2">Geographical Node</th>
                                  <th className="py-1 text-right">RTT</th>
                                </tr>
                              </thead>
                              <tbody className="divide-y divide-slate-800/60">
                                {traceData.hops.map((h) => (
                                  <tr
                                    key={h.hop}
                                    className={
                                      h.hop === traceData.hops.length
                                        ? 'text-rose-300 font-bold'
                                        : 'text-slate-300'
                                    }
                                  >
                                    <td className="py-1 pr-2">#{h.hop}</td>
                                    <td className="py-1 pr-2 text-amber-300">{h.ip}</td>
                                    <td className="py-1 pr-2 truncate max-w-[160px]">{h.hostname}</td>
                                    <td className="py-1 pr-2">{h.location}</td>
                                    <td className="py-1 text-right text-cyan-400">{h.rttMs} ms</td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        </div>
                      </div>
                    )}

                    {/* 5. Tactical Command Buttons: TRACE IP, BLOCK IP, DOWNLOAD PDF/CSV REPORT */}
                    <div className="pt-1 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
                      <button
                        onClick={() => handleTraceIp(alert)}
                        disabled={isTracing}
                        className="flex items-center justify-center gap-1.5 px-3 py-2.5 rounded-xl text-xs font-mono font-bold bg-cyan-600 hover:bg-cyan-500 text-slate-950 shadow-lg shadow-cyan-600/25 transition cursor-pointer"
                      >
                        <Crosshair className={`w-4 h-4 ${isTracing ? 'animate-spin' : ''}`} />
                        <span>{isTracing ? 'TRACING IP...' : 'TRACE IP ORIGIN'}</span>
                      </button>

                      <button
                        onClick={() => handleBlockAndNeutralize(alert)}
                        disabled={isNeutralizing || isIpBlocked}
                        className={`flex items-center justify-center gap-1.5 px-3 py-2.5 rounded-xl text-xs font-mono font-bold transition shadow-lg cursor-pointer ${
                          isIpBlocked
                            ? 'bg-emerald-900/60 text-emerald-300 border border-emerald-700 cursor-default'
                            : 'bg-rose-600 hover:bg-rose-500 text-white shadow-rose-600/30'
                        }`}
                      >
                        {isIpBlocked ? (
                          <>
                            <CheckCircle2 className="w-4 h-4" />
                            <span>IP BLOCKED & QUARANTINED</span>
                          </>
                        ) : (
                          <>
                            <Ban className={`w-4 h-4 ${isNeutralizing ? 'animate-spin' : ''}`} />
                            <span>{isNeutralizing ? 'BLOCKING IP...' : 'BLOCK IP & NEUTRALIZE'}</span>
                          </>
                        )}
                      </button>

                      <button
                        onClick={() => handleDownloadIncidentPdf(alert)}
                        disabled={isDownloadingPdf}
                        className="flex items-center justify-center gap-1.5 px-3 py-2.5 rounded-xl text-xs font-mono font-bold bg-indigo-600 hover:bg-indigo-500 text-white shadow-lg shadow-indigo-600/25 transition cursor-pointer"
                      >
                        <FileText className="w-4 h-4" />
                        <span>{isDownloadingPdf ? 'DOWNLOADING PDF...' : 'DOWNLOAD REPORT (PDF)'}</span>
                      </button>

                      <button
                        onClick={() => handleDownloadAuditCsv(alert)}
                        disabled={isDownloadingCsv}
                        className="flex items-center justify-center gap-1.5 px-3 py-2.5 rounded-xl text-xs font-mono font-bold bg-slate-800 hover:bg-slate-700 text-emerald-300 border border-slate-700 transition cursor-pointer"
                      >
                        <Download className="w-4 h-4" />
                        <span>{isDownloadingCsv ? 'EXPORTING CSV...' : 'EXPORT AUDIT (CSV)'}</span>
                      </button>
                    </div>
                  </div>

                  {/* Footer */}
                  <div className="px-4 py-2 bg-black/60 border-t border-slate-800 flex flex-wrap items-center justify-between gap-2 text-[10px] text-slate-400 font-mono">
                    <span className="flex items-center gap-1.5 text-emerald-400">
                      <Radio className="w-3 h-3 animate-pulse" />
                      <span>The Watch Active Intrusion Defense Shield • Powered by MaSha Tech Innovations</span>
                    </span>
                    {onViewWarRoom && (
                      <button
                        onClick={() => {
                          handleSilenceSiren();
                          onViewWarRoom(alert);
                          handleDismiss(alert.id);
                        }}
                        className="text-cyan-400 hover:text-cyan-300 underline flex items-center gap-1 cursor-pointer"
                      >
                        <span>Open Full SOC War Room</span>
                        <ExternalLink className="w-3 h-3" />
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </>
  );
};
