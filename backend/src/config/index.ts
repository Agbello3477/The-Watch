import dotenv from 'dotenv';
dotenv.config();

export interface TenantConfig {
  systemId: string;
  name: string;
  apiKey: string;
  apiSecret: string;
  description: string;
  primaryContact: string;
  enabled: boolean;
}

export interface SyntheticProbeConfig {
  id: string;
  systemId: string;
  name: string;
  targetUrl: string;
  method: 'GET' | 'POST' | 'HEAD';
  expectedStatus: number;
  intervalSeconds: number;
  timeoutMs: number;
  checkSsl: boolean;
  enabled: boolean;
}

const isProductionCloud =
  process.env.NODE_ENV === 'production' ||
  process.env.RENDER === 'true' ||
  Boolean(process.env.RENDER_SERVICE_ID);

const NOUN_HRMS_FRONTEND_URL = (process.env.NOUN_HRMS_FRONTEND_URL || 'https://nounhrms.web.app').replace(/\/$/, '');
const NOUN_HRMS_API_URL = (process.env.NOUN_HRMS_API_URL || 'https://noun-hrms-server.onrender.com').replace(/\/$/, '');

export const CONFIG = {
  PORT: parseInt(process.env.PORT || '4000', 10),
  UDP_PORT: parseInt(process.env.UDP_PORT || '9876', 10),
  HOST: process.env.HOST || '0.0.0.0',
  ENV: process.env.NODE_ENV || 'development',
  DATABASE_URL: process.env.DATABASE_URL || '',
  REDIS_URL: process.env.REDIS_URL || '',
  HMAC_SECRET: process.env.HMAC_SECRET || 'the-watch-enterprise-hmac-master-key-2026',
  SUPER_ADMIN_EMAIL: process.env.SUPER_ADMIN_EMAIL || 'abdulgaffarbello3477@gmail.com',
  SUPER_ADMIN_INITIAL_PASSWORD: process.env.SUPER_ADMIN_INITIAL_PASSWORD || 'Agbello@3477',
  ANALYST_INITIAL_PASSWORD: process.env.ANALYST_INITIAL_PASSWORD || 'Analyst@2026',
  NOUN_HRMS_FRONTEND_URL,
  NOUN_HRMS_API_URL,
  PRIMARY_EMERGENCY_PHONE: process.env.PRIMARY_EMERGENCY_PHONE || '+2347063054357',
  PRIMARY_EMERGENCY_EMAIL: process.env.PRIMARY_EMERGENCY_EMAIL || 'abdulgaffarbello3477@gmail.com',
  ALERT_EMAIL_RECIPIENTS: [
    process.env.PRIMARY_EMERGENCY_EMAIL || 'abdulgaffarbello3477@gmail.com',
    'admin@institution.edu.ng',
    'it-security-director@institution.edu.ng',
  ],
  SLACK_WEBHOOK_URL: process.env.SLACK_WEBHOOK_URL || '',
  DISCORD_WEBHOOK_URL: process.env.DISCORD_WEBHOOK_URL || '',
  TELEGRAM_BOT_TOKEN: process.env.TELEGRAM_BOT_TOKEN || '',
  TIMEZONE: 'Africa/Lagos', // West Africa Time (WAT / UTC+1)
};

export const REGISTERED_TENANTS: Record<string, TenantConfig> = {
  'NOUN-HRMS': {
    systemId: 'NOUN-HRMS',
    name: 'National Open University HRMS Platform',
    apiKey: process.env.NOUN_HRMS_API_KEY || 'tel_sec_noun_hrms_98234',
    apiSecret: process.env.NOUN_HRMS_API_SECRET || 'sec_sig_noun_8849204',
    description: 'Flagship University Human Resources & Payroll System',
    primaryContact: 'hrms-admin@noun.edu.ng',
    enabled: true,
  },
  'Clinic-EHR': {
    systemId: 'Clinic-EHR',
    name: 'University Clinic Electronic Health Records',
    apiKey: process.env.CLINIC_EHR_API_KEY || 'tel_sec_clinic_ehr_51283',
    apiSecret: process.env.CLINIC_EHR_API_SECRET || 'sec_sig_clinic_441092',
    description: 'Campus Medical & Health Records System',
    primaryContact: 'clinic-sec@noun.edu.ng',
    enabled: true,
  },
  'Security-Dispatch': {
    systemId: 'Security-Dispatch',
    name: 'Campus Incident & Security Dispatch Unit',
    apiKey: process.env.SECURITY_DISPATCH_API_KEY || 'tel_sec_sec_disp_77391',
    apiSecret: process.env.SECURITY_DISPATCH_API_SECRET || 'sec_sig_disp_119028',
    description: 'Physical & Digital Campus Security Dispatch System',
    primaryContact: 'dispatch-ops@noun.edu.ng',
    enabled: true,
  },
};

export const DEFAULT_PROBES: SyntheticProbeConfig[] = [
  {
    id: 'probe-noun-health',
    systemId: 'NOUN-HRMS',
    name: isProductionCloud ? 'NOUN-HRMS Live Portal (nounhrms.web.app)' : 'HRMS Core Health Probe',
    targetUrl: isProductionCloud ? NOUN_HRMS_FRONTEND_URL : 'http://localhost:4000/api/mock/noun/health',
    method: 'GET',
    expectedStatus: 200,
    intervalSeconds: 30,
    timeoutMs: 8000,
    checkSsl: true,
    enabled: true,
  },
  {
    id: 'probe-noun-auth-session',
    systemId: 'NOUN-HRMS',
    name: isProductionCloud ? 'NOUN-HRMS Production API Readiness' : 'Staff Auth Session Validator',
    targetUrl: isProductionCloud
      ? `${NOUN_HRMS_API_URL}/api/health/readiness`
      : 'http://localhost:4000/api/mock/noun/auth/session',
    method: 'GET',
    expectedStatus: 200,
    intervalSeconds: 30,
    timeoutMs: 10000,
    checkSsl: true,
    enabled: true,
  },
  {
    id: 'probe-noun-payroll-status',
    systemId: 'NOUN-HRMS',
    name: 'Payroll Batch Controller Status',
    targetUrl: isProductionCloud
      ? `${NOUN_HRMS_FRONTEND_URL}/login`
      : 'http://localhost:4000/api/mock/noun/payroll/status',
    method: 'GET',
    expectedStatus: 200,
    intervalSeconds: 45,
    timeoutMs: 8000,
    checkSsl: true,
    enabled: true,
  },
  {
    id: 'probe-clinic-ehr-api',
    systemId: 'Clinic-EHR',
    name: 'EHR Medical Records Ingest API',
    targetUrl: 'http://localhost:4000/api/mock/clinic/health',
    method: 'GET',
    expectedStatus: 200,
    intervalSeconds: 60,
    timeoutMs: 5000,
    checkSsl: true,
    enabled: true,
  },
  {
    id: 'probe-security-dispatch-ws',
    systemId: 'Security-Dispatch',
    name: 'Security Dispatch Relay Link',
    targetUrl: 'http://localhost:4000/api/mock/dispatch/health',
    method: 'GET',
    expectedStatus: 200,
    intervalSeconds: 60,
    timeoutMs: 5000,
    checkSsl: true,
    enabled: true,
  },
];
