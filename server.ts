import express from 'express';
import net from 'net';
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import pg from 'pg';
import Database from 'better-sqlite3';
import dotenv from 'dotenv';
import { createServer as createViteServer } from 'vite';
import {
  INITIAL_DB_STATE,
  DEFAULT_APP_USERS,
  SmartOltDatabaseState,
  OltRecord,
  PonPortRecord,
  UplinkPortRecord,
  OltCardRecord,
  VlanRecord,
  OnuRecord,
  AppUserRecord,
} from './src/services/mockDatabase.js';
import {
  cleanZteCliText,
  parseZteRunningConfig,
  parseZteUncfgOutput,
  parseZteOnuStateOutput,
  parseZteOnuBaseinfoOutput,
  parseZteCardOutput,
  parseZteOnuDetailInfo,
  parseZteMultiOnuDetailInfo,
  parseZteWanIpOutput,
  parseZteMultiWanIpOutput,
  parseZtePonPowerRxTable,
  parseZteOpticalAttenuation,
  parseZteMultiOpticalAttenuation,
  parseZteInterfaceTraffic,
  parseZteMultiInterfaceTraffic,
  findNextAvailableOnuIndex,
} from './src/services/oltEngine.js';

process.env.TZ = 'Asia/Jakarta';
dotenv.config();

// ============================================================================
// 0. EXPRESS APP & GLOBAL HTTP SECURITY HARDENING
// ============================================================================
const { Pool } = pg;
const app = express();

// Nonaktifkan header X-Powered-By & ETag agar fingerprint framework tidak terekspos ke scanner (Shodan/Censys)
app.disable('x-powered-by');
app.set('etag', false);
app.set('trust proxy', 1);
app.use(express.json({ limit: '25mb' }));

// Anti-Shodan / Anti-Censys / Network Stealth Helpers
const ALLOWED_CLIENT_IPS = String(process.env.ALLOWED_CLIENT_IPS || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);
const ALLOWED_HOSTNAMES = String(process.env.ALLOWED_HOSTNAMES || '')
  .split(',')
  .map((s) => s.trim().toLowerCase())
  .filter(Boolean);
const STEALTH_BLOCK_SCANNERS =
  String(process.env.STEALTH_BLOCK_SCANNERS ?? 'true').toLowerCase() !== 'false';

const SCANNER_UA_REGEX =
  /(shodan|censys|masscan|zgrab|nmap|nuclei|nikto|sqlmap|zmeu|binaryedge|internetmeasurement|leakix|zoomeye|fofa|expanse|palo\s*alto|netcraft|shadowserver|onyphe|driftnet)/i;
const SCANNER_PROBE_PATH_REGEX =
  /^\/(?:\.env|\.git|\.svn|\.hg|\.ds_store|wp-login\.php|wp-admin|wp-content|xmlrpc\.php|phpmyadmin|pma|adminer|actuator|server-status|server-info|cgi-bin|boaform|hnap1|sdk\/weblanguage|solr|jmx-console|manager\/html|vendor\/phpunit|config\.php|backup\.sql|dump\.sql)(?:\/|$)/i;

function normalizeClientIp(raw: string): string {
  const first = String(raw || '').split(',')[0].trim();
  if (!first) return '';
  const withoutIpv6Prefix = first.replace(/^::ffff:/i, '');
  // Strip IPv4 :port if present
  if (/^\d+\.\d+\.\d+\.\d+:\d+$/.test(withoutIpv6Prefix)) {
    return withoutIpv6Prefix.split(':')[0];
  }
  return withoutIpv6Prefix.toLowerCase();
}

function ipv4ToUint32(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    num = (num << 8) | octet;
  }
  return num >>> 0;
}

function isClientIpAllowed(rawIp: string, allowlist: string[]): boolean {
  if (allowlist.length === 0) return true;
  const ip = normalizeClientIp(rawIp);
  if (!ip) return false;
  if (ip === '127.0.0.1' || ip === '::1') return true;
  const ipInt = ipv4ToUint32(ip);
  for (const entry of allowlist) {
    const clean = entry.toLowerCase();
    if (clean === ip) return true;
    if (clean.includes('/') && ipInt !== null) {
      const [baseIp, bitsRaw] = clean.split('/');
      const bits = Number(bitsRaw);
      const baseInt = ipv4ToUint32(baseIp);
      if (baseInt !== null && Number.isInteger(bits) && bits >= 0 && bits <= 32) {
        const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
        if ((ipInt & mask) === (baseInt & mask)) return true;
      }
    }
  }
  return false;
}

// Pasang HTTP Security & Anti-Indexing Headers + Stealth Scanner Blocking di semua response
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow, noarchive, nosnippet');
  if (req.path.startsWith('/api')) {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
  }

  // 1. Optional IP / CIDR Allowlist (ketika ALLOWED_CLIENT_IPS dikonfigurasi di .env)
  if (ALLOWED_CLIENT_IPS.length > 0) {
    const clientIp =
      String(req.headers['cf-connecting-ip'] || req.headers['x-real-ip'] || req.ip || req.socket.remoteAddress || '');
    if (!isClientIpAllowed(clientIp, ALLOWED_CLIENT_IPS)) {
      res.status(404).end();
      return;
    }
  }

  // 2. Optional Hostname Lock (tolak scan langsung ke IP publik bila ALLOWED_HOSTNAMES diset)
  if (ALLOWED_HOSTNAMES.length > 0) {
    const rawHost = String(req.headers['x-forwarded-host'] || req.headers.host || '')
      .split(',')[0]
      .trim()
      .toLowerCase();
    const hostOnly = rawHost.startsWith('[')
      ? rawHost.replace(/^\[([^\]]+)\](?::\d+)?$/, '$1')
      : rawHost.split(':')[0];
    const isLocalHost = hostOnly === 'localhost' || hostOnly === '127.0.0.1';
    if (!isLocalHost && !ALLOWED_HOSTNAMES.includes(hostOnly)) {
      res.status(404).end();
      return;
    }
  }

  // 3. Blokir bot scanner publik (Shodan, Censys, Masscan, ZGrab, dll.) & probe path umum tanpa banner/HTML
  if (STEALTH_BLOCK_SCANNERS) {
    const ua = String(req.headers['user-agent'] || '');
    if (SCANNER_UA_REGEX.test(ua) || SCANNER_PROBE_PATH_REGEX.test(req.path)) {
      res.status(404).end();
      return;
    }
  }

  next();
});

// Blokir semua crawler/indexer melalui robots.txt
app.get('/robots.txt', (_req, res) => {
  res.type('text/plain').send('User-agent: *\nDisallow: /\n');
});

// Password bootstrap admin disimpan HANYA di server (tidak pernah dibundle ke frontend JS)
const DEFAULT_ADMIN_PASSWORD = process.env.ADMIN_DEFAULT_PASSWORD || '11013009';

/**
 * Validasi host/IP tujuan agar server tidak rentan terhadap SSRF
 * ke alamat metadata cloud (169.254.0.0/16), wildcard 0.0.0.0, atau loopback internal.
 */
function isBlockedSsrfHost(
  rawHost: string,
  options: { allowLoopback?: boolean } = {}
): boolean {
  const host = String(rawHost || '').trim().toLowerCase();
  if (!host || host.length > 253 || !/^[a-z0-9.\-:[\]]+$/.test(host)) {
    return true;
  }
  const cleanHost = host.replace(/^\[|\]$/g, '');
  if (
    cleanHost === '0.0.0.0' ||
    cleanHost === '::' ||
    cleanHost === 'metadata.google.internal' ||
    cleanHost === 'metadata' ||
    cleanHost.startsWith('169.254.') ||
    cleanHost.startsWith('fe80:')
  ) {
    return true;
  }
  if (!options.allowLoopback) {
    if (
      cleanHost === 'localhost' ||
      cleanHost === '::1' ||
      cleanHost.startsWith('127.')
    ) {
      return true;
    }
  }
  return false;
}

function isValidTcpPort(port: unknown): boolean {
  const num = Number(port);
  return Number.isInteger(num) && num >= 1 && num <= 65535;
}

// ============================================================================
// 1. POSTGRESQL CONNECTION CONFIG (Default: localhost:5435, user: likhin)
// ============================================================================
export interface PgConnectionConfig {
  host: string;
  port: number;
  user: string;
  password: string;
  database: string;
}

let currentPgConfig: PgConnectionConfig = {
  host: process.env.PG_HOST || 'localhost',
  port: Number(process.env.PG_PORT || 5435),
  user: process.env.PG_USER || 'likhin',
  password: process.env.PG_PASSWORD || '11013009',
  database: process.env.PG_DATABASE || 'smartolt_db',
};

let pgPool: pg.Pool | null = null;
let activeDbEngine = `PostgreSQL (${currentPgConfig.host}:${currentPgConfig.port})`;
let pgConnected = false;
let pgLastError: string | null = null;

// Local SQLite fallback when running inside cloud preview where user's localhost:5435 is not present.
// When running inside the AI Studio workspace (/app/applet), store runtime SQLite files in /tmp
// so binary .sqlite / .sqlite-shm / .sqlite-wal files are never committed to GitHub.
const isAiStudioWorkspace = process.cwd() === '/app/applet';
const dataDir = isAiStudioWorkspace
  ? '/tmp/smartolt_data'
  : path.resolve(process.cwd(), 'data');
if (!fs.existsSync(dataDir)) {
  fs.mkdirSync(dataDir, { recursive: true });
}
const sqlitePath =
  process.env.SQLITE_PATH || path.join(dataDir, 'smartolt_live.sqlite');
const sqliteDb = new Database(sqlitePath);
sqliteDb.pragma('journal_mode = WAL');

sqliteDb.exec(`
  CREATE TABLE IF NOT EXISTS smartolt_relational_store (
    store_key TEXT PRIMARY KEY,
    json_payload TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS onu_telemetry_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    onu_id INTEGER NOT NULL,
    olt_id INTEGER NOT NULL,
    onu_interface TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    download_mbps REAL NOT NULL DEFAULT 0,
    upload_mbps REAL NOT NULL DEFAULT 0,
    rx_bytes INTEGER DEFAULT 0,
    tx_bytes INTEGER DEFAULT 0,
    onu_rx_dbm REAL DEFAULT NULL,
    olt_rx_dbm REAL DEFAULT NULL,
    onu_tx_dbm REAL DEFAULT NULL,
    phase_state TEXT NOT NULL DEFAULT 'working'
  );

  CREATE INDEX IF NOT EXISTS idx_onu_telemetry_onu_time
    ON onu_telemetry_samples (onu_id, recorded_at);

  CREATE TABLE IF NOT EXISTS olt_interface_telemetry_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    olt_id INTEGER NOT NULL,
    interface_name TEXT NOT NULL,
    interface_type TEXT NOT NULL,
    recorded_at INTEGER NOT NULL,
    download_mbps REAL NOT NULL DEFAULT 0,
    upload_mbps REAL NOT NULL DEFAULT 0,
    in_bytes INTEGER DEFAULT 0,
    out_bytes INTEGER DEFAULT 0
  );

  CREATE INDEX IF NOT EXISTS idx_olt_if_telemetry_time
    ON olt_interface_telemetry_samples (olt_id, interface_name, recorded_at);

  CREATE TABLE IF NOT EXISTS auth_sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    username TEXT NOT NULL,
    role TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_auth_sessions_expires
    ON auth_sessions (expires_at);

  CREATE TABLE IF NOT EXISTS backup_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    label TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at_wib TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    olts_count INTEGER NOT NULL DEFAULT 0,
    onus_count INTEGER NOT NULL DEFAULT 0,
    zones_count INTEGER NOT NULL DEFAULT 0,
    rks_count INTEGER NOT NULL DEFAULT 0,
    users_count INTEGER NOT NULL DEFAULT 0,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    json_payload TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS app_branding (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    brand_name TEXT NOT NULL DEFAULT 'JETCYBERNET',
    brand_logo TEXT NOT NULL DEFAULT '',
    page_title TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT ''
  );
`);

const POSTGRES_SCHEMA_SQL = `
  CREATE TABLE IF NOT EXISTS smartolt_relational_store (
    store_key VARCHAR(64) PRIMARY KEY,
    json_payload TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );

  CREATE TABLE IF NOT EXISTS olts (
    id INTEGER PRIMARY KEY,
    name VARCHAR(120) NOT NULL,
    manufacturer VARCHAR(32) NOT NULL DEFAULT 'ZTE',
    hardware_model VARCHAR(64) NOT NULL DEFAULT 'ZTE-C300M',
    firmware_version VARCHAR(32) NOT NULL DEFAULT 'V2.1.0',
    ip_address VARCHAR(45) NOT NULL,
    vpn_name VARCHAR(64) DEFAULT '',
    vpn_subnet VARCHAR(45) DEFAULT '',
    telnet_port INTEGER NOT NULL DEFAULT 23,
    ssh_port INTEGER NOT NULL DEFAULT 22,
    protocol VARCHAR(16) NOT NULL DEFAULT 'TELNET',
    olt_username VARCHAR(64) NOT NULL,
    olt_password VARCHAR(128) NOT NULL,
    enable_password VARCHAR(128) DEFAULT 'zxr10',
    snmp_read_community VARCHAR(128) NOT NULL,
    snmp_write_community VARCHAR(128) NOT NULL,
    snmp_port INTEGER NOT NULL DEFAULT 161,
    snmp_traps_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    iptv_module BOOLEAN NOT NULL DEFAULT FALSE,
    supported_pon_types VARCHAR(64) NOT NULL DEFAULT 'GPON',
    uplink_interface VARCHAR(64) NOT NULL DEFAULT 'gei_1/19/3',
    warning_rx_dbm NUMERIC(5,2) NOT NULL DEFAULT -28.00,
    critical_rx_dbm NUMERIC(5,2) NOT NULL DEFAULT -30.00,
    ntp_servers VARCHAR(255) DEFAULT '20.101.57.9, 216.239.35.4',
    tr069_profile_name VARCHAR(64) DEFAULT 'DEFAULT-ACS',
    status VARCHAR(32) NOT NULL DEFAULT 'ONLINE',
    last_polled_at VARCHAR(64) DEFAULT ''
  );

  CREATE TABLE IF NOT EXISTS pon_ports (
    id INTEGER PRIMARY KEY,
    olt_id INTEGER NOT NULL REFERENCES olts(id) ON DELETE CASCADE,
    rack SMALLINT NOT NULL DEFAULT 1,
    shelf SMALLINT NOT NULL DEFAULT 3,
    slot SMALLINT NOT NULL DEFAULT 3,
    port_number SMALLINT NOT NULL,
    interface_name VARCHAR(32) NOT NULL,
    board_model VARCHAR(32) NOT NULL DEFAULT 'GTGH',
    description VARCHAR(128) DEFAULT '',
    admin_state VARCHAR(16) NOT NULL DEFAULT 'ENABLED',
    oper_status VARCHAR(16) NOT NULL DEFAULT 'Up',
    online_onus INTEGER NOT NULL DEFAULT 0,
    total_onus INTEGER NOT NULL DEFAULT 0,
    avg_signal_dbm NUMERIC(6,2) DEFAULT NULL,
    tx_power_dbm NUMERIC(6,3) NOT NULL DEFAULT 10.500,
    max_onu_capacity INTEGER NOT NULL DEFAULT 128
  );

  CREATE TABLE IF NOT EXISTS vlans (
    id INTEGER PRIMARY KEY,
    olt_id INTEGER NOT NULL REFERENCES olts(id) ON DELETE CASCADE,
    vlan_id INTEGER NOT NULL,
    name VARCHAR(64) NOT NULL,
    description VARCHAR(150) DEFAULT '',
    service_type VARCHAR(32) NOT NULL DEFAULT 'PPPOE',
    used_for_mgmt_tr069_voip BOOLEAN NOT NULL DEFAULT FALSE,
    used_for_iptv BOOLEAN NOT NULL DEFAULT FALSE,
    dhcp_snooping BOOLEAN NOT NULL DEFAULT FALSE,
    lan_to_lan BOOLEAN NOT NULL DEFAULT FALSE,
    onus_count INTEGER NOT NULL DEFAULT 0
  );

  CREATE TABLE IF NOT EXISTS onus (
    id BIGINT PRIMARY KEY,
    olt_id INTEGER NOT NULL REFERENCES olts(id) ON DELETE CASCADE,
    pon_port_id INTEGER NOT NULL,
    board SMALLINT NOT NULL DEFAULT 3,
    port SMALLINT NOT NULL,
    onu_index SMALLINT DEFAULT NULL,
    serial_number VARCHAR(32) NOT NULL,
    onu_type VARCHAR(50) NOT NULL DEFAULT 'ALL',
    is_authorized BOOLEAN NOT NULL DEFAULT FALSE,
    customer_name VARCHAR(150) DEFAULT NULL,
    address VARCHAR(255) DEFAULT NULL,
    vlan_id INTEGER DEFAULT NULL,
    onu_mode VARCHAR(32) NOT NULL DEFAULT 'Routing',
    wan_mode VARCHAR(64) NOT NULL DEFAULT 'PPPOE',
    config_method VARCHAR(16) NOT NULL DEFAULT 'OMCI',
    wan_remote_access VARCHAR(128) NOT NULL DEFAULT 'Enabled from everywhere in the internet',
    wan_remote_allowed_subnet VARCHAR(64) NOT NULL DEFAULT '0.0.0.0/0',
    pppoe_username VARCHAR(100) DEFAULT NULL,
    pppoe_password VARCHAR(100) DEFAULT NULL,
    phase_state VARCHAR(32) NOT NULL DEFAULT 'working',
    onu_rx_dbm NUMERIC(6,3) DEFAULT NULL,
    onu_tx_dbm NUMERIC(6,3) DEFAULT NULL,
    olt_rx_dbm NUMERIC(6,3) DEFAULT NULL,
    updated_at TIMESTAMPTZ DEFAULT NOW()
  );

  CREATE TABLE IF NOT EXISTS provisioning_logs (
    id BIGINT PRIMARY KEY,
    olt_id INTEGER NOT NULL,
    onu_id BIGINT DEFAULT NULL,
    serial_number VARCHAR(32) NOT NULL,
    action_type VARCHAR(64) NOT NULL,
    interface_target VARCHAR(64) NOT NULL,
    summary_text VARCHAR(255) DEFAULT NULL,
    cli_script TEXT NOT NULL,
    olt_response TEXT DEFAULT NULL,
    execution_status VARCHAR(32) NOT NULL DEFAULT 'SUCCESS',
    executed_by VARCHAR(64) NOT NULL DEFAULT 'likhin',
    duration_ms INTEGER NOT NULL DEFAULT 0,
    created_at VARCHAR(64) NOT NULL
  );

  CREATE TABLE IF NOT EXISTS onu_telemetry_samples (
    id BIGSERIAL PRIMARY KEY,
    onu_id BIGINT NOT NULL,
    olt_id INTEGER NOT NULL,
    onu_interface VARCHAR(64) NOT NULL,
    recorded_at BIGINT NOT NULL,
    download_mbps DOUBLE PRECISION NOT NULL DEFAULT 0,
    upload_mbps DOUBLE PRECISION NOT NULL DEFAULT 0,
    rx_bytes BIGINT DEFAULT 0,
    tx_bytes BIGINT DEFAULT 0,
    onu_rx_dbm DOUBLE PRECISION DEFAULT NULL,
    olt_rx_dbm DOUBLE PRECISION DEFAULT NULL,
    onu_tx_dbm DOUBLE PRECISION DEFAULT NULL,
    phase_state VARCHAR(32) NOT NULL DEFAULT 'working'
  );

  CREATE TABLE IF NOT EXISTS olt_interface_telemetry_samples (
    id BIGSERIAL PRIMARY KEY,
    olt_id INTEGER NOT NULL,
    interface_name VARCHAR(64) NOT NULL,
    interface_type VARCHAR(16) NOT NULL,
    recorded_at BIGINT NOT NULL,
    download_mbps DOUBLE PRECISION NOT NULL DEFAULT 0,
    upload_mbps DOUBLE PRECISION NOT NULL DEFAULT 0,
    in_bytes BIGINT DEFAULT 0,
    out_bytes BIGINT DEFAULT 0
  );

  CREATE TABLE IF NOT EXISTS app_branding (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    brand_name VARCHAR(120) NOT NULL DEFAULT 'JETCYBERNET',
    brand_logo TEXT NOT NULL DEFAULT '',
    page_title VARCHAR(200) NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
  );
`;

function formatPgError(err: unknown): string {
  if (!err) return 'Unknown error';
  const anyErr = err as {
    message?: string;
    code?: string;
    errors?: Array<{ message?: string; code?: string; address?: string; port?: number }>;
  };
  if (Array.isArray(anyErr.errors) && anyErr.errors.length > 0) {
    const parts = anyErr.errors.map(
      (e) => `${e.code || 'ERR'} ${e.address || ''}:${e.port || ''}`.trim()
    );
    return `${anyErr.code || 'AggregateError'} (${parts.join(', ')})`;
  }
  return anyErr.message || anyErr.code || String(err);
}

async function tryConnectSingleHost(
  host: string,
  port: number,
  user: string,
  password: string,
  targetDb: string
): Promise<{ pool: pg.Pool; resolvedDb: string }> {
  const timeoutMs = isAiStudioWorkspace ? 800 : 2500;
  // 1. Try connecting directly to targetDb first
  const directPool = new Pool({
    host,
    port,
    user,
    password,
    database: targetDb,
    max: 15,
    connectionTimeoutMillis: timeoutMs,
  });

  try {
    await directPool.query('SELECT 1');
    return { pool: directPool, resolvedDb: targetDb };
  } catch (directErr) {
    await directPool.end().catch(() => {});
    const errCode = (directErr as { code?: string }).code;
    // If error is NOT "database does not exist" (3D000), rethrow connection/auth error immediately
    if (errCode !== '3D000') {
      throw directErr;
    }
  }

  // 2. Database does not exist yet (3D000): connect to default maintenance DB ('postgres', user, or 'template1') to create it
  const adminDbs = Array.from(new Set(['postgres', user, 'template1']));
  let lastAdminErr: unknown = null;

  for (const adminDb of adminDbs) {
    const adminPool = new Pool({
      host,
      port,
      user,
      password,
      database: adminDb,
      connectionTimeoutMillis: 2500,
    });
    try {
      const dbCheck = await adminPool.query(
        `SELECT 1 FROM pg_database WHERE datname = $1`,
        [targetDb]
      );
      if (dbCheck.rowCount === 0) {
        await adminPool.query(`CREATE DATABASE "${targetDb}"`);
        console.log(
          `[PostgreSQL] Created database "${targetDb}" on ${host}:${port}`
        );
      }
      await adminPool.end().catch(() => {});

      const createdPool = new Pool({
        host,
        port,
        user,
        password,
        database: targetDb,
        max: 15,
        connectionTimeoutMillis: 3000,
      });
      await createdPool.query('SELECT 1');
      return { pool: createdPool, resolvedDb: targetDb };
    } catch (adminErr) {
      lastAdminErr = adminErr;
      await adminPool.end().catch(() => {});
    }
  }

  throw lastAdminErr || new Error(`Could not create database ${targetDb}`);
}

async function initPostgresConnection(cfg: PgConnectionConfig): Promise<{
  connected: boolean;
  error?: string;
}> {
  currentPgConfig = cfg;

  // Inside Docker, localhost:5435 on the host or the dedicated smartolt-postgres container (port 5435)
  // is probed automatically when user configures localhost / 127.0.0.1 / host.docker.internal.
  const isLocalTarget = [
    'localhost',
    '127.0.0.1',
    'host.docker.internal',
    'smartolt-postgres',
  ].includes(cfg.host.trim().toLowerCase());
  const candidateHosts = isLocalTarget
    ? isAiStudioWorkspace
      ? ['127.0.0.1']
      : Array.from(
          new Set([
            'localhost',
            '127.0.0.1',
            'host.docker.internal',
            'smartolt-postgres',
            '172.17.0.1',
            '172.18.0.1',
            cfg.host.trim(),
          ])
        )
    : [cfg.host.trim()];

  const errorsByHost: string[] = [];

  for (const candidateHost of candidateHosts) {
    try {
      const { pool, resolvedDb } = await tryConnectSingleHost(
        candidateHost,
        Number(cfg.port),
        cfg.user,
        cfg.password,
        cfg.database
      );

      if (pgPool) {
        await pgPool.end().catch(() => {});
      }
      pgPool = pool;
      await pgPool.query(POSTGRES_SCHEMA_SQL);

      // Hydrate real historical telemetry samples from PostgreSQL into local SQLite cache on connect
      try {
        const localIfCount = (
          sqliteDb
            .prepare(`SELECT COUNT(*) AS cnt FROM olt_interface_telemetry_samples`)
            .get() as { cnt: number }
        ).cnt;
        if (localIfCount === 0) {
          const pgIfRows = await pgPool.query(
            `SELECT olt_id, interface_name, interface_type, recorded_at, download_mbps, upload_mbps, in_bytes, out_bytes
             FROM olt_interface_telemetry_samples
             ORDER BY recorded_at ASC
             LIMIT 25000`
          );
          const insIf = sqliteDb.prepare(
            `INSERT INTO olt_interface_telemetry_samples (
              olt_id, interface_name, interface_type, recorded_at,
              download_mbps, upload_mbps, in_bytes, out_bytes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
          );
          const txIf = sqliteDb.transaction((rows: typeof pgIfRows.rows) => {
            for (const r of rows) {
              insIf.run(
                Number(r.olt_id),
                String(r.interface_name).toLowerCase(),
                String(r.interface_type),
                Number(r.recorded_at),
                Number(r.download_mbps || 0),
                Number(r.upload_mbps || 0),
                Number(r.in_bytes || 0),
                Number(r.out_bytes || 0)
              );
            }
          });
          txIf(pgIfRows.rows);
        }

        const localOnuCount = (
          sqliteDb
            .prepare(`SELECT COUNT(*) AS cnt FROM onu_telemetry_samples`)
            .get() as { cnt: number }
        ).cnt;
        if (localOnuCount === 0) {
          const pgOnuRows = await pgPool.query(
            `SELECT onu_id, olt_id, onu_interface, recorded_at, download_mbps, upload_mbps, rx_bytes, tx_bytes, onu_rx_dbm, olt_rx_dbm, onu_tx_dbm, phase_state
             FROM onu_telemetry_samples
             ORDER BY recorded_at ASC
             LIMIT 25000`
          );
          const insOnu = sqliteDb.prepare(
            `INSERT INTO onu_telemetry_samples (
              onu_id, olt_id, onu_interface, recorded_at,
              download_mbps, upload_mbps, rx_bytes, tx_bytes,
              onu_rx_dbm, olt_rx_dbm, onu_tx_dbm, phase_state
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          );
          const txOnu = sqliteDb.transaction((rows: typeof pgOnuRows.rows) => {
            for (const r of rows) {
              insOnu.run(
                Number(r.onu_id),
                Number(r.olt_id),
                String(r.onu_interface),
                Number(r.recorded_at),
                Number(r.download_mbps || 0),
                Number(r.upload_mbps || 0),
                Number(r.rx_bytes || 0),
                Number(r.tx_bytes || 0),
                r.onu_rx_dbm !== null ? Number(r.onu_rx_dbm) : null,
                r.olt_rx_dbm !== null ? Number(r.olt_rx_dbm) : null,
                r.onu_tx_dbm !== null ? Number(r.onu_tx_dbm) : null,
                String(r.phase_state || 'working')
              );
            }
          });
          txOnu(pgOnuRows.rows);
        }
      } catch {
        // ignore telemetry hydration warning
      }

      const displayHost = isLocalTarget ? 'localhost' : candidateHost;
      currentPgConfig = {
        ...cfg,
        host: displayHost,
        database: resolvedDb,
      };
      pgConnected = true;
      pgLastError = null;
      activeDbEngine = `PostgreSQL (${cfg.user}@${displayHost}:${cfg.port}/${resolvedDb})`;
      console.log(
        `[SmartOLT DB] Connected to ${activeDbEngine} (via ${candidateHost}:${cfg.port})`
      );
      return { connected: true };
    } catch (err) {
      errorsByHost.push(`${candidateHost}:${cfg.port} -> ${formatPgError(err)}`);
    }
  }

  const msg = errorsByHost.join(' | ');
  pgConnected = false;
  pgLastError = msg;
  pgPool = null;
  activeDbEngine = `PostgreSQL Target (${cfg.host}:${cfg.port}) [Local Cache Active]`;
  console.warn(
    `[SmartOLT DB] PostgreSQL at ${cfg.host}:${cfg.port} (user: ${cfg.user}) not reachable (${msg}). Using persistent SQLite cache until PostgreSQL is reachable.`
  );
  return { connected: false, error: msg };
}

async function syncRelationalTablesToPostgres(
  pool: pg.Pool,
  state: SmartOltDatabaseState
) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    await client.query('DELETE FROM provisioning_logs');
    await client.query('DELETE FROM onus');
    await client.query('DELETE FROM vlans');
    await client.query('DELETE FROM pon_ports');
    await client.query('DELETE FROM olts');

    for (const o of state.olts) {
      await client.query(
        `INSERT INTO olts (
          id, name, manufacturer, hardware_model, firmware_version, ip_address,
          vpn_name, vpn_subnet, telnet_port, ssh_port, protocol, olt_username,
          olt_password, enable_password, snmp_read_community, snmp_write_community,
          snmp_port, snmp_traps_enabled, iptv_module, supported_pon_types,
          uplink_interface, warning_rx_dbm, critical_rx_dbm, ntp_servers,
          tr069_profile_name, status, last_polled_at
        ) VALUES (
          $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27
        )`,
        [
          o.id,
          o.name,
          o.manufacturer || 'ZTE',
          o.hardware_model,
          o.firmware_version,
          o.ip_address,
          o.vpn_name || '',
          o.vpn_subnet || '',
          o.telnet_port,
          o.ssh_port || 22,
          o.protocol || 'TELNET',
          o.olt_username,
          o.olt_password,
          o.enable_password || 'zxr10',
          o.snmp_read_community,
          o.snmp_write_community,
          o.snmp_port,
          Boolean(o.snmp_traps_enabled),
          Boolean(o.iptv_module),
          o.supported_pon_types || 'GPON',
          o.uplink_interface || 'gei_1/19/3',
          o.warning_rx_dbm,
          o.critical_rx_dbm,
          o.ntp_servers || '',
          o.tr069_profile_name || 'DEFAULT-ACS',
          o.status || 'ONLINE',
          o.last_polled_at || '',
        ]
      );
    }

    for (const p of state.pon_ports) {
      if (!state.olts.some((o) => o.id === p.olt_id)) continue;
      await client.query(
        `INSERT INTO pon_ports (
          id, olt_id, rack, shelf, slot, port_number, interface_name,
          board_model, description, admin_state, oper_status, online_onus,
          total_onus, avg_signal_dbm, tx_power_dbm, max_onu_capacity
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`,
        [
          p.id,
          p.olt_id,
          p.rack,
          p.shelf,
          p.slot,
          p.port_number,
          p.interface_name,
          p.board_model,
          p.description,
          p.admin_state,
          p.oper_status,
          p.online_onus,
          p.total_onus,
          p.avg_signal_dbm,
          p.tx_power_dbm,
          p.max_onu_capacity,
        ]
      );
    }

    for (const v of state.vlans) {
      if (!state.olts.some((o) => o.id === v.olt_id)) continue;
      await client.query(
        `INSERT INTO vlans (
          id, olt_id, vlan_id, name, description, service_type,
          used_for_mgmt_tr069_voip, used_for_iptv, dhcp_snooping, lan_to_lan, onus_count
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
        [
          v.id,
          v.olt_id,
          v.vlan_id,
          v.name,
          v.description,
          v.service_type,
          Boolean(v.used_for_mgmt_tr069_voip),
          Boolean(v.used_for_iptv),
          Boolean(v.dhcp_snooping),
          Boolean(v.lan_to_lan),
          v.onus_count,
        ]
      );
    }

    for (const u of state.onus) {
      if (!state.olts.some((o) => o.id === u.olt_id)) continue;
      await client.query(
        `INSERT INTO onus (
          id, olt_id, pon_port_id, board, port, onu_index, serial_number,
          onu_type, is_authorized, customer_name, address, vlan_id,
          onu_mode, wan_mode, config_method, wan_remote_access,
          wan_remote_allowed_subnet, pppoe_username, pppoe_password,
          phase_state, onu_rx_dbm, onu_tx_dbm, olt_rx_dbm
        ) VALUES (
          $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23
        )`,
        [
          u.id,
          u.olt_id,
          u.pon_port_id,
          u.board,
          u.port,
          u.onu_index,
          u.serial_number,
          u.onu_type,
          Boolean(u.is_authorized),
          u.customer_name,
          u.address,
          u.vlan_id,
          u.onu_mode,
          u.wan_mode,
          u.config_method,
          u.wan_remote_access,
          u.wan_remote_allowed_subnet,
          u.pppoe_username,
          u.pppoe_password,
          u.phase_state,
          u.onu_rx_dbm,
          u.onu_tx_dbm,
          u.olt_rx_dbm,
        ]
      );
    }

    for (const l of state.provisioning_logs) {
      await client.query(
        `INSERT INTO provisioning_logs (
          id, olt_id, onu_id, serial_number, action_type, interface_target,
          summary_text, cli_script, olt_response, execution_status,
          executed_by, duration_ms, created_at
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
        [
          l.id,
          l.olt_id,
          l.onu_id,
          l.serial_number,
          l.action_type,
          l.interface_target,
          l.summary_text || '',
          l.cli_script,
          l.olt_response,
          l.execution_status,
          l.executed_by,
          l.duration_ms,
          l.created_at,
        ]
      );
    }

    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK');
    console.warn('[PostgreSQL Relational Mirror Warning]:', (err as Error).message);
  } finally {
    client.release();
  }
}

let latestMemoryState: SmartOltDatabaseState | null = null;
let pgWriteChain: Promise<void> = Promise.resolve();

function mergeCollectionById<T extends { id: number }>(
  primary: T[] | undefined,
  secondary: T[] | undefined
): T[] {
  const map = new Map<number, T>();
  for (const item of secondary || []) {
    if (item && typeof item.id === 'number') {
      map.set(item.id, item);
    }
  }
  for (const item of primary || []) {
    if (item && typeof item.id === 'number') {
      map.set(item.id, item);
    }
  }
  return Array.from(map.values());
}

const INVALID_ONU_TYPE_TOKENS = new Set([
  'ENABLE',
  'DISABLE',
  'ENABLED',
  'DISABLED',
  'WORKING',
  'OFFLINE',
  'DYINGGASP',
  'LOS',
  'LOGGING',
  'SYNCMIB',
  'READY',
  'INITIAL',
  'UNKNOWN',
]);

function normalizeOnuTypeValue(rawType: string | null | undefined): string {
  const clean = String(rawType || '').trim();
  if (!clean || INVALID_ONU_TYPE_TOKENS.has(clean.toUpperCase())) return 'ALL';
  return clean;
}

function buildDeterministicOnuId(
  oltId: number,
  board: number,
  port: number,
  onuIndex: number
): number {
  return oltId * 10000000 + board * 100000 + port * 1000 + onuIndex;
}

/**
 * Deduplicate authorized & unconfigured ONUs, clean invalid onu_type tokens (e.g. "ENABLE"),
 * and guarantee strictly unique numeric IDs so React never keeps orphaned ghost rows and
 * PostgreSQL relational mirror never hits duplicate primary key errors.
 */
function deduplicateAndNormalizeOnus(onus: OnuRecord[] | undefined): {
  onus: OnuRecord[];
  changed: boolean;
} {
  if (!Array.isArray(onus)) return { onus: [], changed: false };
  let changed = false;

  const isRealName = (n: string | null | undefined): boolean =>
    Boolean(n && n.trim() && !n.trim().startsWith('ONU-'));
  const isRealSn = (sn: string | null | undefined): boolean =>
    Boolean(sn && sn.trim() && !sn.trim().toUpperCase().startsWith('ONU-'));
  const isRealAddr = (a: string | null | undefined): boolean =>
    Boolean(a && a.trim() && a.trim().toLowerCase() !== 'none');

  const scoreAuthOnu = (u: OnuRecord): number => {
    let s = 0;
    if (u.zone_id) s += 8;
    if (u.odb_id) s += 8;
    if (u.sector_id) s += 4;
    if (isRealName(u.customer_name)) s += 5;
    if (isRealAddr(u.address)) s += 3;
    if (u.phase_state === 'working') s += 4;
    if (u.onu_rx_dbm !== null && u.onu_rx_dbm !== undefined) s += 3;
    if (u.config_method === 'TR069') s += 2;
    if (normalizeOnuTypeValue(u.onu_type) !== 'ALL') s += 2;
    if (u.onu_index !== null && u.onu_index !== undefined) s += 2;
    return s;
  };

  const mergeAuthPair = (a: OnuRecord, b: OnuRecord): OnuRecord => {
    const [primary, secondary] = scoreAuthOnu(b) > scoreAuthOnu(a) ? [b, a] : [a, b];
    const normPrimaryType = normalizeOnuTypeValue(primary.onu_type);
    const normSecondaryType = normalizeOnuTypeValue(secondary.onu_type);
    const bestType =
      normPrimaryType !== 'ALL' ? normPrimaryType : normSecondaryType;

    return {
      ...secondary,
      ...primary,
      onu_type: bestType,
      serial_number: isRealSn(primary.serial_number)
        ? primary.serial_number
        : secondary.serial_number,
      customer_name: isRealName(primary.customer_name)
        ? primary.customer_name
        : isRealName(secondary.customer_name)
        ? secondary.customer_name
        : primary.customer_name,
      address: isRealAddr(primary.address)
        ? primary.address
        : isRealAddr(secondary.address)
        ? secondary.address
        : primary.address,
      zone_id: primary.zone_id ?? secondary.zone_id ?? null,
      sector_id: primary.sector_id ?? secondary.sector_id ?? null,
      odb_id: primary.odb_id ?? secondary.odb_id ?? null,
      odb_port: primary.odb_port ?? secondary.odb_port ?? null,
      onu_index: primary.onu_index ?? secondary.onu_index ?? null,
      onu_rx_dbm: primary.onu_rx_dbm ?? secondary.onu_rx_dbm ?? null,
      onu_tx_dbm: primary.onu_tx_dbm ?? secondary.onu_tx_dbm ?? null,
      olt_rx_dbm: primary.olt_rx_dbm ?? secondary.olt_rx_dbm ?? null,
      ip_address:
        primary.ip_address && primary.ip_address !== '0.0.0.0'
          ? primary.ip_address
          : secondary.ip_address || null,
      pppoe_username:
        primary.pppoe_username && !primary.pppoe_username.startsWith('ONU-')
          ? primary.pppoe_username
          : secondary.pppoe_username || primary.pppoe_username,
      pppoe_password: primary.pppoe_password || secondary.pppoe_password,
      attached_vlan_ids:
        primary.attached_vlan_ids && primary.attached_vlan_ids.length > 0
          ? primary.attached_vlan_ids
          : secondary.attached_vlan_ids,
    };
  };

  const authList: OnuRecord[] = [];
  const authIdxByCoord = new Map<string, number>();
  const authIdxBySn = new Map<string, number>();
  const rawUncfgList: OnuRecord[] = [];

  for (const raw of onus) {
    if (!raw || typeof raw !== 'object') {
      changed = true;
      continue;
    }
    const cleanType = normalizeOnuTypeValue(raw.onu_type);
    const u: OnuRecord =
      cleanType !== raw.onu_type ? ((changed = true), { ...raw, onu_type: cleanType }) : raw;

    if (!u.is_authorized) {
      rawUncfgList.push(u);
      continue;
    }

    const coordKey =
      u.onu_index !== null && u.onu_index !== undefined
        ? `${u.olt_id}:${u.board}:${u.port}:${u.onu_index}`
        : null;
    const snKey = isRealSn(u.serial_number)
      ? `${u.olt_id}:${u.serial_number.trim().toUpperCase()}`
      : null;

    let existingIdx: number | undefined;
    if (coordKey && authIdxByCoord.has(coordKey)) {
      existingIdx = authIdxByCoord.get(coordKey);
    } else if (snKey && authIdxBySn.has(snKey)) {
      existingIdx = authIdxBySn.get(snKey);
    }

    if (existingIdx !== undefined) {
      changed = true;
      const merged = mergeAuthPair(authList[existingIdx], u);
      authList[existingIdx] = merged;
      if (merged.onu_index !== null && merged.onu_index !== undefined) {
        authIdxByCoord.set(
          `${merged.olt_id}:${merged.board}:${merged.port}:${merged.onu_index}`,
          existingIdx
        );
      }
      if (isRealSn(merged.serial_number)) {
        authIdxBySn.set(
          `${merged.olt_id}:${merged.serial_number.trim().toUpperCase()}`,
          existingIdx
        );
      }
    } else {
      const idx = authList.length;
      authList.push(u);
      if (coordKey) authIdxByCoord.set(coordKey, idx);
      if (snKey) authIdxBySn.set(snKey, idx);
    }
  }

  // Deduplicate unconfigured ONUs and drop any already authorized on the same OLT
  const uncfgList: OnuRecord[] = [];
  const seenUncfgSn = new Set<string>();
  for (const u of rawUncfgList) {
    const snKey = `${u.olt_id}:${String(u.serial_number || '').trim().toUpperCase()}`;
    if (authIdxBySn.has(snKey) || seenUncfgSn.has(snKey)) {
      changed = true;
      continue;
    }
    seenUncfgSn.add(snKey);
    uncfgList.push(u);
  }

  // Guarantee strictly unique numeric IDs across all ONUs
  const combined = [...authList, ...uncfgList];
  const usedIds = new Set<number>();
  const finalOnus: OnuRecord[] = combined.map((u, idx) => {
    const rawId = Number(u.id);
    if (Number.isSafeInteger(rawId) && rawId > 0 && !usedIds.has(rawId)) {
      usedIds.add(rawId);
      return u;
    }
    changed = true;
    let candidate =
      u.is_authorized && u.onu_index !== null && u.onu_index !== undefined
        ? buildDeterministicOnuId(u.olt_id || 1, u.board || 1, u.port || 1, u.onu_index)
        : Date.now() + idx * 17 + 1;
    while (usedIds.has(candidate)) {
      candidate += 1;
    }
    usedIds.add(candidate);
    return { ...u, id: candidate };
  });

  return { onus: finalOnus, changed };
}

async function loadDatabaseState(): Promise<SmartOltDatabaseState> {
  if (latestMemoryState) {
    return JSON.parse(JSON.stringify(latestMemoryState)) as SmartOltDatabaseState;
  }

  let sqliteState: SmartOltDatabaseState | null = null;
  try {
    const row = sqliteDb
      .prepare(
        `SELECT json_payload FROM smartolt_relational_store WHERE store_key = 'MAIN_STATE'`
      )
      .get() as { json_payload: string } | undefined;
    if (row && row.json_payload) {
      sqliteState = JSON.parse(row.json_payload) as SmartOltDatabaseState;
    }
  } catch {
    // ignore sqlite read error
  }

  if (pgPool && pgConnected) {
    try {
      const res = await pgPool.query(
        `SELECT json_payload FROM smartolt_relational_store WHERE store_key = 'MAIN_STATE' LIMIT 1`
      );
      if (res.rows.length > 0 && res.rows[0].json_payload) {
      const parsed = JSON.parse(res.rows[0].json_payload) as SmartOltDatabaseState;
      parsed.users = bootstrapAndHashUsers(parsed.users);
      // Reconcile zones, sectors, odbs, and ONUs from SQLite cache if SQLite has newer/more records
      if (sqliteState) {
        parsed.zones = mergeCollectionById(sqliteState.zones, parsed.zones);
        parsed.sectors = mergeCollectionById(sqliteState.sectors, parsed.sectors);
        parsed.odbs = mergeCollectionById(sqliteState.odbs, parsed.odbs);
        parsed.auto_provisioning_tasks = mergeCollectionById(
          sqliteState.auto_provisioning_tasks,
          parsed.auto_provisioning_tasks
        );
        parsed.auto_provisioning_history = mergeCollectionById(
          sqliteState.auto_provisioning_history,
          parsed.auto_provisioning_history
        );
        parsed.task_audit_logs = mergeCollectionById(
          sqliteState.task_audit_logs,
          parsed.task_audit_logs
        );
        if (Array.isArray(sqliteState.onus)) {
          const sqliteOnuById = new Map(sqliteState.onus.map((u) => [u.id, u]));
          parsed.onus = parsed.onus.map((pu) => {
            const su = sqliteOnuById.get(pu.id);
            if (!su) return pu;
            return {
              ...pu,
              zone_id: su.zone_id ?? pu.zone_id ?? null,
              sector_id: su.sector_id ?? pu.sector_id ?? null,
              odb_id: su.odb_id ?? pu.odb_id ?? null,
              odb_port: su.odb_port ?? pu.odb_port ?? null,
              customer_name:
                su.customer_name && !su.customer_name.startsWith('ONU-')
                  ? su.customer_name
                  : pu.customer_name,
              address:
                su.address && su.address !== 'none'
                  ? su.address
                  : pu.address,
              contact:
                su.contact && su.contact !== 'None'
                  ? su.contact
                  : pu.contact,
            };
          });
          const existingKeys = new Set(
            parsed.onus.map((u) => `${u.olt_id}:${u.board}:${u.port}:${u.onu_index ?? u.serial_number}`)
          );
          for (const su of sqliteState.onus) {
            const k = `${su.olt_id}:${su.board}:${su.port}:${su.onu_index ?? su.serial_number}`;
            if (!existingKeys.has(k)) {
              existingKeys.add(k);
              parsed.onus.push(su);
            }
          }
        }
      }
      const dedupedPg = deduplicateAndNormalizeOnus(parsed.onus);
      parsed.onus = dedupedPg.onus;
      latestMemoryState = JSON.parse(JSON.stringify(parsed)) as SmartOltDatabaseState;
      if (dedupedPg.changed) {
        void saveDatabaseState(parsed);
      }
      return parsed;
    }
    if (sqliteState) {
      sqliteState.users = bootstrapAndHashUsers(sqliteState.users);
      await saveDatabaseState(sqliteState);
      return sqliteState;
    }
    const bootstrappedInitial: SmartOltDatabaseState = {
      ...INITIAL_DB_STATE,
      users: bootstrapAndHashUsers(INITIAL_DB_STATE.users),
    };
    await saveDatabaseState(bootstrappedInitial);
    return bootstrappedInitial;
  } catch (err) {
    console.warn('[PostgreSQL Load Fallback]:', (err as Error).message);
  }
}

  const candidateSeedPaths = [
    path.join(dataDir, 'local_preview_seed.json'),
    path.resolve(process.cwd(), 'local_preview_seed.json'),
  ];
  const activeSeedPath = candidateSeedPaths.find((p) => fs.existsSync(p));

  if (sqliteState) {
    sqliteState.users = bootstrapAndHashUsers(sqliteState.users);
    if (
      sqliteState.olts.length === 0 &&
      sqliteState.onus.length === 0 &&
      activeSeedPath
    ) {
      try {
        const rawSeed = JSON.parse(
          fs.readFileSync(activeSeedPath, 'utf8')
        ) as Partial<SmartOltDatabaseState>;
        const seeded: SmartOltDatabaseState = {
          ...INITIAL_DB_STATE,
          ...rawSeed,
          users: bootstrapAndHashUsers(rawSeed.users || sqliteState.users),
        };
        await saveDatabaseState(seeded);
        return seeded;
      } catch {
        // ignore seed parse error
      }
    }
    const dedupedSqlite = deduplicateAndNormalizeOnus(sqliteState.onus);
    sqliteState.onus = dedupedSqlite.onus;
    latestMemoryState = JSON.parse(JSON.stringify(sqliteState)) as SmartOltDatabaseState;
    if (dedupedSqlite.changed) {
      void saveDatabaseState(sqliteState);
    }
    return sqliteState;
  }

  if (activeSeedPath) {
    try {
      const rawSeed = JSON.parse(
        fs.readFileSync(activeSeedPath, 'utf8')
      ) as Partial<SmartOltDatabaseState>;
      const seeded: SmartOltDatabaseState = {
        ...INITIAL_DB_STATE,
        ...rawSeed,
        users: bootstrapAndHashUsers(rawSeed.users || INITIAL_DB_STATE.users),
      };
      await saveDatabaseState(seeded);
      return seeded;
    } catch {
      // ignore seed parse error
    }
  }

const bootstrappedDefault: SmartOltDatabaseState = {
  ...INITIAL_DB_STATE,
  users: bootstrapAndHashUsers(INITIAL_DB_STATE.users),
};
await saveDatabaseState(bootstrappedDefault);
return bootstrappedDefault;
}

async function saveDatabaseState(state: SmartOltDatabaseState): Promise<void> {
  const cleanCopy = JSON.parse(JSON.stringify(state)) as SmartOltDatabaseState;
  if (Array.isArray(cleanCopy.onus)) {
    cleanCopy.onus = deduplicateAndNormalizeOnus(cleanCopy.onus).onus;
  }
  latestMemoryState = cleanCopy;
  const payload = JSON.stringify(cleanCopy);
  const now = new Date().toISOString();

  // 1. Write synchronously to SQLite first so local persistence is instant (<1ms)
  try {
    sqliteDb
      .prepare(
        `INSERT INTO smartolt_relational_store (store_key, json_payload, updated_at)
         VALUES ('MAIN_STATE', ?, ?)
         ON CONFLICT(store_key) DO UPDATE SET json_payload = excluded.json_payload, updated_at = excluded.updated_at`
      )
      .run(payload, now);
  } catch (err) {
    console.warn('[SQLite Save Warning]:', (err as Error).message);
  }

  // 2. Serialize PostgreSQL writes so an older slow query can never overwrite a newer state
  if (pgPool && pgConnected) {
    const poolRef = pgPool;
    pgWriteChain = pgWriteChain
      .then(async () => {
        await poolRef.query(
          `INSERT INTO smartolt_relational_store (store_key, json_payload, updated_at)
           VALUES ('MAIN_STATE', $1, NOW())
           ON CONFLICT (store_key) DO UPDATE
           SET json_payload = EXCLUDED.json_payload, updated_at = NOW()`,
          [payload]
        );
        await syncRelationalTablesToPostgres(poolRef, cleanCopy);
      })
      .catch((err) => {
        console.warn('[PostgreSQL Save Warning]:', (err as Error).message);
      });
    await pgWriteChain;
  }
}

// ============================================================================
// 2. REAL TCP TELNET CLIENT FOR ZTE / HUAWEI OLT (IAC + PROMPT STATE MACHINE)
// ============================================================================

/**
 * Strip Telnet IAC (0xFF) negotiation sequences from incoming chunk and send
 * standard WONT/DONT/DO replies so ZTE C300/C320 & Huawei Telnet daemons
 * immediately present the Username:/Password: prompt.
 */
function handleTelnetIacAndExtractText(
  socket: net.Socket,
  chunk: Buffer
): string {
  const cleanBytes: number[] = [];
  const replies: number[] = [];
  let i = 0;

  while (i < chunk.length) {
    if (chunk[i] === 0xff) {
      if (i + 1 >= chunk.length) break;
      const cmd = chunk[i + 1];

      // Escaped 0xFF
      if (cmd === 0xff) {
        cleanBytes.push(0xff);
        i += 2;
        continue;
      }

      // Subnegotiation IAC SB (0xFA) ... IAC SE (0xF0)
      if (cmd === 0xfa) {
        i += 2;
        while (i < chunk.length) {
          if (chunk[i] === 0xff && chunk[i + 1] === 0xf0) {
            i += 2;
            break;
          }
          i++;
        }
        continue;
      }

      // 3-byte IAC commands: WILL (0xFB), WONT (0xFC), DO (0xFD), DONT (0xFE)
      if (cmd >= 0xfb && cmd <= 0xfe && i + 2 < chunk.length) {
        const opt = chunk[i + 2];
        if (cmd === 0xfd) {
          // Server says DO <opt> -> Reply WONT <opt>
          replies.push(0xff, 0xfc, opt);
        } else if (cmd === 0xfb) {
          // Server says WILL <opt> -> Accept ECHO (1) & SGA (3), otherwise DONT
          if (opt === 1 || opt === 3) {
            replies.push(0xff, 0xfd, opt);
          } else {
            replies.push(0xff, 0xfe, opt);
          }
        }
        i += 3;
        continue;
      }

      // 2-byte IAC command
      i += 2;
      continue;
    }

    // Strip NULL bytes (0x00) that some Telnet servers send after CR
    if (chunk[i] !== 0x00) {
      cleanBytes.push(chunk[i]);
    }
    i++;
  }

  if (replies.length > 0 && !socket.destroyed) {
    socket.write(Buffer.from(replies));
  }

  return Buffer.from(cleanBytes).toString('utf8');
}

/**
 * Convert multi-line CLI scripts into executable ZTE/Huawei CLI commands.
 * Automatically converts standalone `!` separators inside configuration blocks
 * into `exit` so ZTE sub-modes (`interface gpon-olt_...`, `interface gpon-onu_...`,
 * `pon-onu-mng ...`, `vlan database`, `gpon`, `onu-pnp`) cleanly return to `(config)#`.
 */
export function normalizeCliCommandsForExecution(
  rawCommands: string[] | string
): string[] {
  const inputLines = (
    Array.isArray(rawCommands) ? rawCommands.join('\n') : String(rawCommands)
  ).split(/\r?\n/);

  const hasExplicitExits = inputLines.some((l) => /^exit$/i.test(l.trim()));
  const result: string[] = [];
  let inConfigMode = false;
  let inSubBlock = false;

  // Note: `vlan <id>` is a sub-command inside `vlan database` on ZTE C300, NOT a top-level block!
  const isTopSubBlockStart = (cmd: string): boolean =>
    /^(interface\s+|pon-onu-mng\s+|vlan\s+database\b|gpon\b|epon\b|pon\b|onu-pnp\b)/i.test(
      cmd
    );

  for (const raw of inputLines) {
    // Hapus karakter kontrol berbahaya (\x00, ESC, Telnet IAC 0xFF) sebelum dikirim ke socket Telnet
    const line = raw
      .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\xff]/g, '')
      .trim();
    if (!line || line.startsWith('#')) continue;

    if (/^(configure\s+terminal|conf\s+t)$/i.test(line)) {
      inConfigMode = true;
      inSubBlock = false;
      result.push('configure terminal');
      continue;
    }

    if (line.startsWith('!')) {
      if (line === '!' && inConfigMode && inSubBlock && !hasExplicitExits) {
        result.push('exit');
        inSubBlock = false;
      }
      continue;
    }

    if (/^end$/i.test(line)) {
      inConfigMode = false;
      inSubBlock = false;
      result.push('end');
      continue;
    }

    if (/^exit$/i.test(line)) {
      inSubBlock = false;
      result.push('exit');
      continue;
    }

    if (!hasExplicitExits && inConfigMode && isTopSubBlockStart(line)) {
      if (inSubBlock) {
        result.push('exit');
      }
      inSubBlock = true;
      result.push(line);
      continue;
    }

    result.push(line);
  }

  return result;
}

/**
 * Check if the current trailing line of the Telnet buffer ends with a valid
 * ZTE (`ZXAN#`, `ZXAN(config)#`, `ZXAN(config-if)#`, `ZXAN(gpon-onu-mng)#`) or Huawei CLI prompt.
 */
function hasCliPromptAtEnd(buffer: string): {
  isPrompt: boolean;
  isUserMode: boolean;
  mode: string;
} {
  const cleaned = buffer
    .replace(/\x1b\[[0-9;?]*[a-zA-Z]/g, '')
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '');
  // Split on both LF (\n) and bare CR (\r) used by ZTE horizontal line scrolling
  const lines = cleaned.split(/[\r\n]+/);
  let lastLine = '';
  for (let i = lines.length - 1; i >= 0; i--) {
    if (lines[i].trim().length > 0) {
      lastLine = lines[i].trim();
      break;
    }
  }
  if (!lastLine) return { isPrompt: false, isUserMode: false, mode: '' };

  // Avoid matching comment lines or separator lines
  if (lastLine.startsWith('!') || lastLine.startsWith('#') || lastLine.startsWith('---')) {
    return { isPrompt: false, isUserMode: false, mode: '' };
  }

  // Standard ZTE/Huawei prompt: `ZXAN#`, `ZXAN>`, `ZXAN(config)#`, `ZXAN(config-if)#`, `ZXAN(gpon-onu-mng)#`
  const promptRegex = /^[A-Za-z0-9_.\-:\/]+(?:\(([^\r\n()]{1,48})\))?([>#])\s*$/;
  const match = lastLine.match(promptRegex);
  if (!match) {
    return { isPrompt: false, isUserMode: false, mode: '' };
  }
  return {
    isPrompt: true,
    isUserMode: match[2] === '>',
    mode: (match[1] || '').trim().toLowerCase(),
  };
}

// ============================================================================
// PERSISTENT SINGLE-SESSION TELNET POOL PER OLT (ANTI MAX-SESSION & ANTI LOCKOUT)
// Maintains AT MOST 1 authenticated VTY session per OLT (`host:port`) and reuses
// it across all polls & commands instead of repeatedly logging in/out every 30s.
// Automatically logs out cleanly (`end` + `exit`) after 90s idle or on shutdown.
// Trips an immediate 1-strike 10-minute background pause on ANY login failure so
// ZTE C300/C320 `max-login-fail` / `max-session` can NEVER lock the username!
// ============================================================================
const telnetHostQueue = new Map<string, Promise<void>>();
const telnetHostActive = new Set<string>();
const telnetHostLastClosedAt = new Map<string, number>();
const telnetHostAuthBackoff = new Map<
  string,
  { untilMs: number; reason: string }
>();
const TELNET_MIN_COOLDOWN_MS = 4000; // 4s gap after a closed VTY so ZTE AAA always decrements session count
const TELNET_IDLE_LOGOUT_MS = 90_000; // Auto-logout cleanly after 90s idle so manual PuTTY/SSH always has VTY slots
const TELNET_AUTH_BACKOFF_MS = 10 * 60 * 1000; // 10-minute backoff on ANY 1st login rejection/lockout

const TELNET_LOCKOUT_OR_MAX_SESSION_RE =
  /(user\s+.*lock(?:ed)?|account\s+.*lock(?:ed)?|is\s+locked|too\s+many\s+(?:users|sessions|connections)|max(?:imum)?[\s_-]*(?:number\s+of\s+)?(?:session|user|vty|login)|exceed(?:ed)?\s+.*(?:session|user|limit|max)|reach(?:ed|es)?\s+.*(?:max|limit|upper)|upper\s+limit|no\s+free\s+vty|all\s+vty.*busy|vty\s+.*(?:full|busy|exhausted)|connection\s+limit|session\s+limit|try\s+again\s+later|blocked)/i;
const TELNET_AUTH_FAIL_RE =
  /(authentication\s+failed|login\s+(?:incorrect|failed|rejected)|bad\s+passwords?|access\s+denied|invalid\s+user(?:name)?|wrong\s+password|username\s+or\s+password\s+(?:is\s+)?(?:invalid|incorrect|wrong)|password\s+(?:error|invalid|incorrect))/i;

function getTelnetHostKey(host: string, port: number): string {
  return `${String(host || '').trim().toLowerCase()}:${Number(port) || 23}`;
}

function getTelnetCredSignature(
  username?: string,
  password?: string,
  enablePassword?: string
): string {
  return `${username || ''}\0${password || ''}\0${enablePassword || ''}`;
}

function clearTelnetAuthBackoff(host: string, port: number) {
  const hostKey = getTelnetHostKey(host, port);
  telnetHostAuthBackoff.delete(hostKey);
}

function tripTelnetAuthBackoff(host: string, port: number, reason: string) {
  const hostKey = getTelnetHostKey(host, port);
  telnetHostAuthBackoff.set(hostKey, {
    untilMs: Date.now() + TELNET_AUTH_BACKOFF_MS,
    reason,
  });
  console.warn(
    `[OLT Telnet Guard] Tripped 10-min background pause for ${hostKey}: ${reason}`
  );
}

type PooledBatchResult = {
  ok: boolean;
  reachable: boolean;
  authLocked?: boolean;
  staleReusedSocket?: boolean;
  output: string;
  commandsExecuted: string[];
  durationMs: number;
  error?: string;
};

type PooledStage =
  | 'CONNECTING'
  | 'WAIT_USER'
  | 'WAIT_PASS'
  | 'WAIT_ENABLE_PASS'
  | 'WAIT_PROMPT'
  | 'INIT_TERMINAL'
  | 'READY'
  | 'EXEC_CMDS'
  | 'LOGGING_OUT'
  | 'CLOSED';

class PooledOltTelnetSession {
  public readonly host: string;
  public readonly port: number;
  public readonly hostKey: string;
  public readonly credSignature: string;
  private readonly username: string;
  private readonly password: string;
  private readonly enablePassword: string;

  private socket: net.Socket;
  private stage: PooledStage = 'CONNECTING';
  private tcpConnected = false;
  private stepBuffer = '';
  private currentPromptMode = '';
  private inConfigTerminal = false;
  private logoutExitAttempts = 0;

  private idleLogoutTimer: NodeJS.Timeout | null = null;
  private connectTimer: NodeJS.Timeout | null = null;
  private wakeTimer: NodeJS.Timeout | null = null;
  private loginTimer: NodeJS.Timeout | null = null;
  private stepTimer: NodeJS.Timeout | null = null;
  private promptDebounceTimer: NodeJS.Timeout | null = null;
  private batchTimeoutTimer: NodeJS.Timeout | null = null;
  private logoutTimer: NodeJS.Timeout | null = null;

  private connectResolve: ((res: { ok: boolean; reachable: boolean; authLocked?: boolean; error?: string; output: string }) => void) | null = null;
  private loginOutput = '';

  // Active command batch state
  private batchResolve: ((res: PooledBatchResult) => void) | null = null;
  private batchStartTime = 0;
  private batchNormalizedCmds: string[] = [];
  private batchQueue: string[] = [];
  private batchCmdIndex = 0;
  private batchCurrentCmd = '';
  private batchWaitingForPrompt = false;
  private batchSawOnuRegistration = false;
  private batchAutoReConfigCount = 0;
  private batchOutput = '';
  private batchReceivedAnyData = false;
  private batchWasReused = false;

  private closeWaiters: Array<() => void> = [];

  constructor(params: {
    host: string;
    port: number;
    username?: string;
    password?: string;
    enablePassword?: string;
  }) {
    this.host = params.host;
    this.port = Number(params.port) || 23;
    this.hostKey = getTelnetHostKey(this.host, this.port);
    this.username = params.username || 'zte';
    this.password = params.password || '';
    this.enablePassword = params.enablePassword || params.password || 'zxr10';
    this.credSignature = getTelnetCredSignature(
      params.username,
      params.password,
      params.enablePassword
    );
    this.socket = new net.Socket();
    this.socket.setKeepAlive(true, 20_000);
    this.bindSocketEvents();
  }

  public isAliveAndReady(): boolean {
    return (
      this.stage === 'READY' &&
      this.tcpConnected &&
      !this.socket.destroyed &&
      this.socket.writable
    );
  }

  public isClosed(): boolean {
    return this.stage === 'CLOSED' || this.socket.destroyed;
  }

  private clearIdleTimer() {
    if (this.idleLogoutTimer) {
      clearTimeout(this.idleLogoutTimer);
      this.idleLogoutTimer = null;
    }
  }

  private armIdleTimer() {
    this.clearIdleTimer();
    if (this.stage !== 'READY') return;
    this.idleLogoutTimer = setTimeout(() => {
      if (this.stage === 'READY' && !telnetHostActive.has(this.hostKey)) {
        void this.gracefulClose('idle-timeout');
      }
    }, TELNET_IDLE_LOGOUT_MS);
  }

  private clearAllTimers() {
    this.clearIdleTimer();
    if (this.connectTimer) {
      clearTimeout(this.connectTimer);
      this.connectTimer = null;
    }
    if (this.wakeTimer) {
      clearTimeout(this.wakeTimer);
      this.wakeTimer = null;
    }
    if (this.loginTimer) {
      clearTimeout(this.loginTimer);
      this.loginTimer = null;
    }
    if (this.stepTimer) {
      clearTimeout(this.stepTimer);
      this.stepTimer = null;
    }
    if (this.promptDebounceTimer) {
      clearTimeout(this.promptDebounceTimer);
      this.promptDebounceTimer = null;
    }
    if (this.batchTimeoutTimer) {
      clearTimeout(this.batchTimeoutTimer);
      this.batchTimeoutTimer = null;
    }
    if (this.logoutTimer) {
      clearTimeout(this.logoutTimer);
      this.logoutTimer = null;
    }
  }

  private clearBatchTimers() {
    if (this.stepTimer) {
      clearTimeout(this.stepTimer);
      this.stepTimer = null;
    }
    if (this.promptDebounceTimer) {
      clearTimeout(this.promptDebounceTimer);
      this.promptDebounceTimer = null;
    }
    if (this.batchTimeoutTimer) {
      clearTimeout(this.batchTimeoutTimer);
      this.batchTimeoutTimer = null;
    }
  }

  private settleConnect(res: {
    ok: boolean;
    reachable: boolean;
    authLocked?: boolean;
    error?: string;
    output: string;
  }) {
    if (this.connectTimer) {
      clearTimeout(this.connectTimer);
      this.connectTimer = null;
    }
    if (this.wakeTimer) {
      clearTimeout(this.wakeTimer);
      this.wakeTimer = null;
    }
    if (this.loginTimer) {
      clearTimeout(this.loginTimer);
      this.loginTimer = null;
    }
    const fn = this.connectResolve;
    this.connectResolve = null;
    if (fn) fn(res);
  }

  private settleBatch(res: PooledBatchResult) {
    this.clearBatchTimers();
    const fn = this.batchResolve;
    this.batchResolve = null;
    if (fn) fn(res);
  }

  private finalizeClosed() {
    if (this.stage === 'CLOSED') return;
    const prevStage = this.stage;
    this.stage = 'CLOSED';
    this.clearAllTimers();

    if (telnetSessionPool.get(this.hostKey) === this) {
      telnetSessionPool.delete(this.hostKey);
    }
    telnetHostLastClosedAt.set(this.hostKey, Date.now());

    try {
      if (!this.socket.destroyed) {
        this.socket.end();
        setTimeout(() => {
          try {
            if (!this.socket.destroyed) this.socket.destroy();
          } catch {
            // ignore
          }
        }, 120);
      }
    } catch {
      try {
        this.socket.destroy();
      } catch {
        // ignore
      }
    }

    // Settle any pending login promise
    if (this.connectResolve) {
      const combined = this.loginOutput;
      const isLockedOrAuth =
        TELNET_LOCKOUT_OR_MAX_SESSION_RE.test(combined) ||
        TELNET_AUTH_FAIL_RE.test(combined);
      const isLoginPhase =
        this.tcpConnected &&
        (prevStage === 'WAIT_USER' ||
          prevStage === 'WAIT_PASS' ||
          prevStage === 'WAIT_PROMPT' ||
          prevStage === 'WAIT_ENABLE_PASS');

      if (isLockedOrAuth || isLoginPhase) {
        const msg = isLockedOrAuth
          ? 'OLT menolak login (max-session penuh / user terkunci / auth gagal). Background polling dijeda 10 menit.'
          : 'OLT menutup sesi saat login (kemungkinan max-session penuh atau user terkunci). Background polling dijeda 10 menit.';
        tripTelnetAuthBackoff(this.host, this.port, msg);
        this.settleConnect({
          ok: false,
          reachable: true,
          authLocked: true,
          error: msg,
          output: cleanZteCliText(combined),
        });
      } else {
        this.settleConnect({
          ok: false,
          reachable: false,
          error: `Koneksi Telnet ke ${this.host}:${this.port} terputus sebelum login selesai.`,
          output: cleanZteCliText(combined),
        });
      }
    }

    // Settle any pending command batch
    if (this.batchResolve) {
      if (this.batchOutput.trim().length > 0 && prevStage === 'EXEC_CMDS') {
        this.settleBatch({
          ok: true,
          reachable: true,
          output: cleanZteCliText(this.batchOutput),
          commandsExecuted: this.batchNormalizedCmds,
          durationMs: Date.now() - this.batchStartTime,
        });
      } else {
        this.settleBatch({
          ok: false,
          reachable: this.batchWasReused,
          staleReusedSocket: this.batchWasReused && !this.batchReceivedAnyData,
          output: cleanZteCliText(this.batchOutput),
          commandsExecuted: this.batchNormalizedCmds,
          durationMs: Date.now() - this.batchStartTime,
          error: 'Sesi Telnet OLT tertutup saat menjalankan perintah.',
        });
      }
    }

    const waiters = this.closeWaiters.splice(0);
    for (const w of waiters) w();
  }

  public gracefulClose(reason = 'manual'): Promise<void> {
    if (this.stage === 'CLOSED' || this.socket.destroyed) {
      this.finalizeClosed();
      return Promise.resolve();
    }
    if (this.stage === 'LOGGING_OUT') {
      return new Promise((resolve) => this.closeWaiters.push(resolve));
    }

    const shouldSendExit =
      this.tcpConnected &&
      this.socket.writable &&
      this.stage !== 'CONNECTING' &&
      this.stage !== 'WAIT_USER' &&
      this.stage !== 'WAIT_PASS';

    if (!shouldSendExit) {
      this.finalizeClosed();
      return Promise.resolve();
    }

    this.stage = 'LOGGING_OUT';
    this.clearIdleTimer();
    this.clearBatchTimers();
    this.stepBuffer = '';
    this.logoutExitAttempts = 1;

    return new Promise((resolve) => {
      this.closeWaiters.push(resolve);
      try {
        if (reason === 'timeout' || reason === 'error') {
          this.socket.write('\x03');
        }
        if (this.inConfigTerminal || this.currentPromptMode !== '') {
          this.socket.write('end\r\n');
          setTimeout(() => {
            if (this.stage === 'LOGGING_OUT' && !this.socket.destroyed && this.socket.writable) {
              try {
                this.socket.write('exit\r\n');
              } catch {
                // ignore
              }
            }
          }, 220);
        } else {
          this.socket.write('exit\r\n');
        }
      } catch {
        this.finalizeClosed();
        return;
      }

      // Wait up to 2500ms for ZTE OLT to cleanly close the VTY via TCP FIN
      this.logoutTimer = setTimeout(() => {
        this.finalizeClosed();
      }, 2500);
    });
  }

  public connectAndAuthenticate(): Promise<{
    ok: boolean;
    reachable: boolean;
    authLocked?: boolean;
    error?: string;
    output: string;
  }> {
    return new Promise((resolve) => {
      this.connectResolve = resolve;
      this.stage = 'WAIT_USER';
      this.loginOutput = '';
      this.stepBuffer = '';

      this.connectTimer = setTimeout(() => {
        if (!this.tcpConnected && this.stage !== 'CLOSED') {
          this.settleConnect({
            ok: false,
            reachable: false,
            error: `TCP connect timed out to ${this.host}:${this.port} (4500ms)`,
            output: '',
          });
          this.finalizeClosed();
        }
      }, 4500);

      this.loginTimer = setTimeout(() => {
        if (this.connectResolve && this.stage !== 'CLOSED') {
          const msg = `Telnet login timed out on ${this.host}:${this.port} (15000ms)`;
          if (this.tcpConnected) {
            tripTelnetAuthBackoff(this.host, this.port, msg);
          }
          this.settleConnect({
            ok: false,
            reachable: this.tcpConnected,
            authLocked: this.tcpConnected,
            error: msg,
            output: cleanZteCliText(this.loginOutput),
          });
          void this.gracefulClose('timeout');
        }
      }, 15000);

      try {
        this.socket.connect(this.port, this.host, () => {
          this.tcpConnected = true;
          if (this.connectTimer) {
            clearTimeout(this.connectTimer);
            this.connectTimer = null;
          }
          this.wakeTimer = setTimeout(() => {
            if (
              this.stage === 'WAIT_USER' &&
              this.stepBuffer.trim().length === 0 &&
              !this.socket.destroyed
            ) {
              try {
                this.socket.write('\r\n');
              } catch {
                // ignore
              }
            }
          }, 3000);
        });
      } catch (err) {
        this.settleConnect({
          ok: false,
          reachable: false,
          error: (err as Error).message,
          output: '',
        });
        this.finalizeClosed();
      }
    });
  }

  public executeBatch(
    normalizedCmds: string[],
    timeoutMs: number,
    wasReused: boolean
  ): Promise<PooledBatchResult> {
    return new Promise((resolve) => {
      if (!this.isAliveAndReady()) {
        resolve({
          ok: false,
          reachable: false,
          staleReusedSocket: wasReused,
          output: '',
          commandsExecuted: normalizedCmds,
          durationMs: 0,
          error: 'Pooled Telnet session is not ready.',
        });
        return;
      }

      this.clearIdleTimer();
      this.stage = 'EXEC_CMDS';
      this.batchResolve = resolve;
      this.batchStartTime = Date.now();
      this.batchNormalizedCmds = normalizedCmds;
      // Filter out bare top-level `exit` at root prompt so callers never accidentally kill our persistent session
      this.batchQueue = [...normalizedCmds];
      this.batchCmdIndex = 0;
      this.batchCurrentCmd = '';
      this.batchWaitingForPrompt = false;
      this.batchSawOnuRegistration = false;
      this.batchAutoReConfigCount = 0;
      this.batchOutput = '';
      this.batchReceivedAnyData = false;
      this.batchWasReused = wasReused;
      this.stepBuffer = '';
      this.inConfigTerminal = false;

      this.batchTimeoutTimer = setTimeout(() => {
        if (this.stage === 'EXEC_CMDS' && this.batchResolve) {
          const partial = this.batchOutput;
          const hasUsefulOutput = partial.trim().length > 0;
          this.settleBatch({
            ok: hasUsefulOutput,
            reachable: true,
            output: cleanZteCliText(partial),
            commandsExecuted: this.batchNormalizedCmds,
            durationMs: Date.now() - this.batchStartTime,
            error: hasUsefulOutput
              ? undefined
              : `Command batch timed out on ${this.host}:${this.port} (${timeoutMs}ms)`,
          });
          // Cleanly log out a stalled session so it never leaves a zombie VTY
          void this.gracefulClose('timeout');
        }
      }, timeoutMs);

      this.sendNextCommand();
    });
  }

  private armCommandWatchdog(cmd: string) {
    if (this.stepTimer) {
      clearTimeout(this.stepTimer);
      this.stepTimer = null;
    }
    const trimmed = cmd.trim();
    const isFullRunCfg = /^show\s+running-config\s*$/i.test(trimmed);
    const isSlowCmd =
      /^(write|wr|show\s+running-config|show\s+interface|show\s+onu|show\s+gpon|show\s+pon|show\s+card|reset-card|no\s+onu\s+\d+|onu\s+\d+\s+type)/i.test(
        trimmed
      );
    const idleLimitMs = isFullRunCfg ? 25000 : isSlowCmd ? 12000 : 2500;
    this.stepTimer = setTimeout(() => {
      if (this.batchWaitingForPrompt && this.stage === 'EXEC_CMDS') {
        this.batchWaitingForPrompt = false;
        this.sendNextCommand();
      }
    }, idleLimitMs);
  }

  private finishBatchSuccess() {
    this.clearBatchTimers();
    this.stage = 'READY';
    const out = this.batchOutput;
    const cmds = this.batchNormalizedCmds;
    const dur = Date.now() - this.batchStartTime;
    this.settleBatch({
      ok: true,
      reachable: true,
      output: cleanZteCliText(out),
      commandsExecuted: cmds,
      durationMs: dur,
    });
    this.armIdleTimer();
  }

  private sendNextCommand() {
    if (this.stage !== 'EXEC_CMDS' || this.socket.destroyed) return;
    if (this.stepTimer) {
      clearTimeout(this.stepTimer);
      this.stepTimer = null;
    }
    if (this.promptDebounceTimer) {
      clearTimeout(this.promptDebounceTimer);
      this.promptDebounceTimer = null;
    }

    if (this.batchCmdIndex >= this.batchQueue.length) {
      // Ensure we always return to root EXEC (`ZXAN#`) before leaving the pooled session READY
      if (this.inConfigTerminal || this.currentPromptMode !== '') {
        this.inConfigTerminal = false;
        this.batchCurrentCmd = 'end';
        this.stepBuffer = '';
        this.batchWaitingForPrompt = true;
        try {
          this.socket.write('end\r\n');
          this.armCommandWatchdog('end');
        } catch {
          this.finishBatchSuccess();
        }
        return;
      }
      this.finishBatchSuccess();
      return;
    }

    const prevCmd = this.batchCurrentCmd;
    let nextCmd = '';
    while (this.batchCmdIndex < this.batchQueue.length) {
      const candidate = this.batchQueue[this.batchCmdIndex++];
      // Never send bare `exit` when already at root EXEC prompt (`ZXAN#`) — that would log out the pooled VTY!
      if (/^exit$/i.test(candidate) && this.currentPromptMode === '' && !this.inConfigTerminal) {
        continue;
      }
      // Guard: if OLT is ALREADY at ZXAN(config)# and more config lines remain before `end`/`write`,
      // skip `exit` so a failed sub-block never drops out of configure terminal
      if (
        /^exit$/i.test(candidate) &&
        this.currentPromptMode === 'config' &&
        this.inConfigTerminal
      ) {
        const remaining = this.batchQueue.slice(this.batchCmdIndex);
        const hasMoreConfigAfterExit = remaining.some(
          (c) => !/^(end|write|wr|exit)$/i.test(c.trim())
        );
        if (hasMoreConfigAfterExit) {
          continue;
        }
      }
      nextCmd = candidate;
      break;
    }

    if (!nextCmd) {
      this.sendNextCommand();
      return;
    }

    if (
      this.inConfigTerminal &&
      this.currentPromptMode === '' &&
      this.batchAutoReConfigCount < 3 &&
      !/^(configure\s+terminal|conf\s+t|end|write|wr|exit|terminal\s+|show\s+)/i.test(
        nextCmd
      )
    ) {
      this.batchAutoReConfigCount++;
      this.batchCmdIndex--;
      nextCmd = 'configure terminal';
    }

    this.batchCurrentCmd = nextCmd;
    if (/^(configure\s+terminal|conf\s+t)$/i.test(this.batchCurrentCmd)) {
      this.inConfigTerminal = true;
    } else if (/^end$/i.test(this.batchCurrentCmd)) {
      this.inConfigTerminal = false;
    }
    if (/^onu\s+\d+\s+type\s+/i.test(this.batchCurrentCmd)) {
      this.batchSawOnuRegistration = true;
    }

    const writeNow = () => {
      if (this.stage !== 'EXEC_CMDS' || this.socket.destroyed) return;
      this.stepBuffer = '';
      this.batchWaitingForPrompt = true;
      try {
        this.socket.write(this.batchCurrentCmd + '\r\n');
        this.armCommandWatchdog(this.batchCurrentCmd);
      } catch {
        this.finalizeClosed();
      }
    };

    if (
      /^no\s+onu\s+\d+/i.test(prevCmd) &&
      /^onu\s+\d+\s+type\s+/i.test(this.batchCurrentCmd)
    ) {
      setTimeout(writeNow, 800);
      return;
    }

    if (
      this.batchSawOnuRegistration &&
      /^pon-onu-mng\s+/i.test(this.batchCurrentCmd)
    ) {
      this.batchSawOnuRegistration = false;
      setTimeout(writeNow, 1200);
      return;
    }

    writeNow();
  }

  private bindSocketEvents() {
    this.socket.on('data', (rawChunk: Buffer) => {
      const text = handleTelnetIacAndExtractText(this.socket, rawChunk);
      if (!text) return;

      if (this.stage === 'LOGGING_OUT') {
        this.stepBuffer += text;
        if (/save.*(\[yes\/no\]|\(yes\/no\)|\[y\/n\]|\(y\/n\))/i.test(this.stepBuffer)) {
          this.stepBuffer = '';
          try {
            this.socket.write('no\r\n');
          } catch {
            // ignore
          }
          return;
        }
        if (/(\[yes\/no\]|\(yes\/no\)|\[y\/n\]|\(y\/n\)|confirm)/i.test(this.stepBuffer)) {
          this.stepBuffer = '';
          try {
            this.socket.write('yes\r\n');
          } catch {
            // ignore
          }
          return;
        }
        const promptCheck = hasCliPromptAtEnd(this.stepBuffer);
        if (promptCheck.isPrompt && this.logoutExitAttempts < 4) {
          this.logoutExitAttempts++;
          this.stepBuffer = '';
          try {
            this.socket.write(promptCheck.mode ? 'end\r\n' : 'exit\r\n');
          } catch {
            // ignore
          }
        }
        return;
      }

      if (this.stage === 'READY') {
        // Ignore unsolicited OLT syslog/trap lines while idle; detect if OLT forced logout
        if (/(username|login|user\s*name)\s*:/i.test(text)) {
          this.finalizeClosed();
        }
        return;
      }

      // Login phases
      if (
        this.stage === 'WAIT_USER' ||
        this.stage === 'WAIT_PASS' ||
        this.stage === 'WAIT_PROMPT' ||
        this.stage === 'WAIT_ENABLE_PASS' ||
        this.stage === 'INIT_TERMINAL'
      ) {
        this.loginOutput += text;
        this.stepBuffer += text;

        if (this.stage !== 'INIT_TERMINAL') {
          if (TELNET_LOCKOUT_OR_MAX_SESSION_RE.test(this.stepBuffer)) {
            const msg =
              'OLT Telnet ditolak: Username terkunci atau max-session VTY penuh. Background polling dijeda 10 menit.';
            tripTelnetAuthBackoff(this.host, this.port, msg);
            this.settleConnect({
              ok: false,
              reachable: true,
              authLocked: true,
              error: msg,
              output: cleanZteCliText(this.loginOutput),
            });
            this.finalizeClosed();
            return;
          }
          if (TELNET_AUTH_FAIL_RE.test(this.stepBuffer)) {
            const msg =
              'OLT Telnet authentication failed (username/password ditolak). Background polling dijeda 10 menit agar user tidak ter-lock.';
            tripTelnetAuthBackoff(this.host, this.port, msg);
            this.settleConnect({
              ok: false,
              reachable: true,
              authLocked: true,
              error: msg,
              output: cleanZteCliText(this.loginOutput),
            });
            this.finalizeClosed();
            return;
          }
        }

        const enterInitTerminal = (promptMode: string) => {
          clearTelnetAuthBackoff(this.host, this.port);
          this.currentPromptMode = promptMode;
          this.stepBuffer = '';
          this.stage = 'INIT_TERMINAL';
          try {
            this.socket.write('terminal length 0\r\n');
          } catch {
            this.finalizeClosed();
            return;
          }
          // Fallback: if terminal length 0 completes without re-prompting within 1500ms, mark READY anyway
          if (this.stepTimer) clearTimeout(this.stepTimer);
          this.stepTimer = setTimeout(() => {
            if (this.stage === 'INIT_TERMINAL') {
              this.stage = 'READY';
              this.stepBuffer = '';
              this.settleConnect({
                ok: true,
                reachable: true,
                output: cleanZteCliText(this.loginOutput),
              });
            }
          }, 1500);
        };

        if (this.stage === 'INIT_TERMINAL') {
          const promptCheck = hasCliPromptAtEnd(this.stepBuffer);
          if (promptCheck.isPrompt) {
            if (this.stepTimer) {
              clearTimeout(this.stepTimer);
              this.stepTimer = null;
            }
            this.currentPromptMode = promptCheck.mode;
            this.stage = 'READY';
            this.stepBuffer = '';
            this.settleConnect({
              ok: true,
              reachable: true,
              output: cleanZteCliText(this.loginOutput),
            });
          }
          return;
        }

        if (this.stage === 'WAIT_USER') {
          if (/(username|login|user\s*name)\s*:/i.test(this.stepBuffer)) {
            if (this.wakeTimer) {
              clearTimeout(this.wakeTimer);
              this.wakeTimer = null;
            }
            this.stepBuffer = '';
            this.stage = 'WAIT_PASS';
            this.socket.write(this.username + '\r\n');
            return;
          }
          if (/password\s*:/i.test(this.stepBuffer)) {
            if (this.wakeTimer) {
              clearTimeout(this.wakeTimer);
              this.wakeTimer = null;
            }
            this.stepBuffer = '';
            this.stage = 'WAIT_PROMPT';
            this.socket.write(this.password + '\r\n');
            return;
          }
          const promptCheck = hasCliPromptAtEnd(this.stepBuffer);
          if (promptCheck.isPrompt) {
            if (this.wakeTimer) {
              clearTimeout(this.wakeTimer);
              this.wakeTimer = null;
            }
            if (promptCheck.isUserMode) {
              this.stepBuffer = '';
              this.stage = 'WAIT_ENABLE_PASS';
              this.socket.write('enable\r\n');
            } else {
              enterInitTerminal(promptCheck.mode);
            }
            return;
          }
        } else if (this.stage === 'WAIT_PASS') {
          if (/password\s*:/i.test(this.stepBuffer)) {
            this.stepBuffer = '';
            this.stage = 'WAIT_PROMPT';
            this.socket.write(this.password + '\r\n');
            return;
          }
          const promptCheck = hasCliPromptAtEnd(this.stepBuffer);
          if (promptCheck.isPrompt) {
            enterInitTerminal(promptCheck.mode);
            return;
          }
        } else if (this.stage === 'WAIT_PROMPT' || this.stage === 'WAIT_ENABLE_PASS') {
          if (/(username|login|user\s*name)\s*:/i.test(this.stepBuffer)) {
            const msg =
              'OLT Telnet login ditolak (kembali ke prompt Username). Background polling dijeda 10 menit agar user tidak ter-lock.';
            tripTelnetAuthBackoff(this.host, this.port, msg);
            this.settleConnect({
              ok: false,
              reachable: true,
              authLocked: true,
              error: msg,
              output: cleanZteCliText(this.loginOutput),
            });
            this.finalizeClosed();
            return;
          }
          if (this.stage === 'WAIT_ENABLE_PASS' && /password\s*:/i.test(this.stepBuffer)) {
            this.stepBuffer = '';
            this.stage = 'WAIT_PROMPT';
            this.socket.write(this.enablePassword + '\r\n');
            return;
          }
          const promptCheck = hasCliPromptAtEnd(this.stepBuffer);
          if (promptCheck.isPrompt) {
            if (promptCheck.isUserMode) {
              this.stepBuffer = '';
              this.stage = 'WAIT_ENABLE_PASS';
              this.socket.write('enable\r\n');
            } else {
              enterInitTerminal(promptCheck.mode);
            }
            return;
          }
        }
        return;
      }

      // EXEC_CMDS phase
      if (this.stage === 'EXEC_CMDS') {
        this.batchReceivedAnyData = true;
        this.batchOutput += text;
        this.stepBuffer += text;

        // Handle `--More--` paging automatically
        if (/--\s*More\s*--/i.test(this.stepBuffer)) {
          this.stepBuffer = this.stepBuffer.replace(/--\s*More\s*--[\x08 \t]*/gi, '');
          this.batchOutput = this.batchOutput.replace(/--\s*More\s*--[\x08 \t]*/gi, '');
          try {
            this.socket.write(' ');
          } catch {
            // ignore
          }
          this.armCommandWatchdog(this.batchCurrentCmd);
          return;
        }

        // Handle interactive confirmation prompts
        if (
          /(\[yes\/no\]|\(yes\/no\)|\[y\/n\]|\(y\/n\)|confirm\s+to\s+\w+|are\s+you\s+sure)/i.test(
            this.stepBuffer
          )
        ) {
          this.stepBuffer = '';
          try {
            this.socket.write('yes\r\n');
          } catch {
            // ignore
          }
          this.armCommandWatchdog(this.batchCurrentCmd);
          return;
        }

        this.armCommandWatchdog(this.batchCurrentCmd);

        if (this.batchWaitingForPrompt) {
          const isFullRunCfg = /^show\s+running-config\s*$/i.test(
            this.batchCurrentCmd.trim()
          );
          if (
            isFullRunCfg &&
            /building\s+configuration/i.test(this.stepBuffer) &&
            !/\bend\b/i.test(this.stepBuffer) &&
            !/interface\s+/i.test(this.stepBuffer)
          ) {
            return;
          }

          const promptCheck = hasCliPromptAtEnd(this.stepBuffer);
          if (promptCheck.isPrompt) {
            this.currentPromptMode = promptCheck.mode;
            if (this.promptDebounceTimer) clearTimeout(this.promptDebounceTimer);
            this.promptDebounceTimer = setTimeout(() => {
              if (this.batchWaitingForPrompt && this.stage === 'EXEC_CMDS') {
                this.batchWaitingForPrompt = false;
                this.sendNextCommand();
              }
            }, 90);
          }
        }
      }
    });

    this.socket.on('end', () => {
      this.finalizeClosed();
    });

    this.socket.on('close', () => {
      this.finalizeClosed();
    });

    this.socket.on('error', (err) => {
      if (this.connectResolve && this.stage !== 'LOGGING_OUT') {
        this.settleConnect({
          ok: false,
          reachable: false,
          error: err.message,
          output: cleanZteCliText(this.loginOutput),
        });
      }
      this.finalizeClosed();
    });
  }
}

const telnetSessionPool = new Map<string, PooledOltTelnetSession>();

async function closePooledTelnetSession(host: string, port: number): Promise<void> {
  const hostKey = getTelnetHostKey(host, port);
  const existing = telnetSessionPool.get(hostKey);
  if (existing) {
    await existing.gracefulClose('credential-or-reset');
  }
}

async function closeAllPooledTelnetSessions(): Promise<void> {
  const sessions = Array.from(telnetSessionPool.values());
  await Promise.allSettled(sessions.map((s) => s.gracefulClose('shutdown')));
}

// Ensure restarting/stopping the server cleanly logs out all OLT VTY sessions!
for (const sig of ['SIGINT', 'SIGTERM'] as const) {
  process.once(sig, () => {
    void closeAllPooledTelnetSessions().finally(() => {
      process.exit(0);
    });
  });
}

async function executeTelnetSession(params: {
  host: string;
  port: number;
  username?: string;
  password?: string;
  enablePassword?: string;
  commands: string[];
  timeoutMs?: number;
  isBackground?: boolean;
}): Promise<{
  ok: boolean;
  reachable: boolean;
  skipped?: boolean;
  authLocked?: boolean;
  output: string;
  commandsExecuted: string[];
  durationMs: number;
  error?: string;
}> {
  const startTime = Date.now();
  const portNum = Number(params.port) || 23;
  const hostKey = getTelnetHostKey(params.host, portNum);
  const normalizedCmds = normalizeCliCommandsForExecution(params.commands);

  // Guard 1: Check 10-min anti-lockout circuit breaker for background polls
  const backoff = telnetHostAuthBackoff.get(hostKey);
  if (backoff && Date.now() < backoff.untilMs) {
    if (params.isBackground) {
      return {
        ok: false,
        reachable: true,
        skipped: true,
        authLocked: true,
        output: '',
        commandsExecuted: [],
        durationMs: 0,
        error: `Telnet dijeda (anti-lockout): ${backoff.reason}`,
      };
    }
    // Manual user action explicitly clears backoff so user can retry after unlocking/fixing credentials
    telnetHostAuthBackoff.delete(hostKey);
  }

  // Guard 2: If a command batch is already running on this OLT, skip background polls instead of queuing
  if (params.isBackground && telnetHostActive.has(hostKey)) {
    return {
      ok: true,
      reachable: true,
      skipped: true,
      output: '',
      commandsExecuted: [],
      durationMs: 0,
    };
  }

  // Guard 3: Strict per-OLT mutex queue (max 1 active operation & max 1 persistent VTY per host:port)
  const prevChain = telnetHostQueue.get(hostKey) || Promise.resolve();
  let releaseLock!: () => void;
  const myLock = new Promise<void>((res) => {
    releaseLock = res;
  });
  const nextChain = prevChain.then(() => myLock);
  telnetHostQueue.set(hostKey, nextChain);

  await prevChain;

  // Re-check backoff after acquiring mutex
  const postWaitBackoff = telnetHostAuthBackoff.get(hostKey);
  if (params.isBackground && postWaitBackoff && Date.now() < postWaitBackoff.untilMs) {
    releaseLock();
    return {
      ok: false,
      reachable: true,
      skipped: true,
      authLocked: true,
      output: '',
      commandsExecuted: [],
      durationMs: Date.now() - startTime,
      error: `Telnet dijeda (anti-lockout): ${postWaitBackoff.reason}`,
    };
  }

  telnetHostActive.add(hostKey);

  const hasHeavyShow = normalizedCmds.some((c) =>
    /^(show\s+running-config|show\s+gpon|show\s+onu|write|wr)/i.test(c)
  );
  const batchTimeoutMs =
    params.timeoutMs ||
    Math.max(hasHeavyShow ? 60000 : 28000, normalizedCmds.length * 700 + 15000);
  const credSig = getTelnetCredSignature(
    params.username,
    params.password,
    params.enablePassword
  );

  const openFreshSession = async (): Promise<
    | { session: PooledOltTelnetSession; errorRes?: undefined }
    | { session?: undefined; errorRes: PooledBatchResult }
  > => {
    const lastClosed = telnetHostLastClosedAt.get(hostKey) || 0;
    const waitCooldownMs = TELNET_MIN_COOLDOWN_MS - (Date.now() - lastClosed);
    if (waitCooldownMs > 0) {
      await new Promise((r) => setTimeout(r, waitCooldownMs));
    }

    const session = new PooledOltTelnetSession({
      host: params.host,
      port: portNum,
      username: params.username,
      password: params.password,
      enablePassword: params.enablePassword,
    });
    telnetSessionPool.set(hostKey, session);

    const connRes = await session.connectAndAuthenticate();
    if (!connRes.ok) {
      return {
        errorRes: {
          ok: false,
          reachable: connRes.reachable,
          authLocked: connRes.authLocked,
          output: connRes.output,
          commandsExecuted: normalizedCmds,
          durationMs: Date.now() - startTime,
          error: connRes.error,
        },
      };
    }
    return { session };
  };

  try {
    let existing = telnetSessionPool.get(hostKey);
    if (existing && existing.credSignature !== credSig) {
      await existing.gracefulClose('credential-changed');
      existing = undefined;
    }

    // Fast path: REUSE the already-authenticated persistent VTY session (ZERO new login!)
    if (existing && existing.isAliveAndReady()) {
      const reusedRes = await existing.executeBatch(
        normalizedCmds,
        batchTimeoutMs,
        true
      );
      if (!reusedRes.staleReusedSocket) {
        return reusedRes;
      }
      // If the OLT's own idle exec-timeout had just closed the socket, fall through ONCE to reconnect cleanly
    } else if (existing) {
      await existing.gracefulClose('stale');
    }

    // Check backoff again before opening a fresh TCP/Telnet login
    const beforeFreshBackoff = telnetHostAuthBackoff.get(hostKey);
    if (params.isBackground && beforeFreshBackoff && Date.now() < beforeFreshBackoff.untilMs) {
      return {
        ok: false,
        reachable: true,
        skipped: true,
        authLocked: true,
        output: '',
        commandsExecuted: [],
        durationMs: Date.now() - startTime,
        error: `Telnet dijeda (anti-lockout): ${beforeFreshBackoff.reason}`,
      };
    }

    const fresh = await openFreshSession();
    if (fresh.errorRes || !fresh.session) {
      return fresh.errorRes!;
    }
    return await fresh.session.executeBatch(normalizedCmds, batchTimeoutMs, false);
  } finally {
    telnetHostActive.delete(hostKey);
    releaseLock();
    if (telnetHostQueue.get(hostKey) === nextChain) {
      telnetHostQueue.delete(hostKey);
    }
  }
}

/**
 * Helper to automatically fetch per-port `interface gpon-olt_1/B/P`, `baseinfo`,
 * `interface gpon-onu_1/B/P:I`, `pon-onu-mng`, and `detail-info` from ZTE OLT via Telnet
 * whenever `show gpon onu state` (or active ports) has ONUs that were not yet captured
 * by `show running-config`.
 */
async function fetchMissingOnuConfigsFromOlt(params: {
  host: string;
  port: number;
  username?: string;
  password?: string;
  enablePassword?: string;
  combinedOutputSoFar: string;
  existingOnusInDb: OnuRecord[];
  oltId: number;
}): Promise<string> {
  const {
    host,
    port,
    username,
    password,
    enablePassword,
    combinedOutputSoFar,
    existingOnusInDb,
    oltId,
  } = params;

  let extraOutput = '';
  let parsedCfg = parseZteRunningConfig(combinedOutputSoFar);
  let parsedStates = parseZteOnuStateOutput(combinedOutputSoFar);
  let baseinfoMap = parseZteOnuBaseinfoOutput(combinedOutputSoFar);

  // Step A: If global `show gpon onu state` returned 0 states AND `parsedCfg.onus` has <= 1 ONU,
  // query `show gpon onu baseinfo` and per-port `show gpon onu state gpon-olt_1/3/<p>` + `show running-config interface gpon-olt_1/3/<p>`
  if (parsedStates.length <= 1 && parsedCfg.onus.length <= 1) {
    const portDiscoveryCmds: string[] = ['show gpon onu baseinfo', 'show gpon onu state'];
    for (let p = 1; p <= 16; p++) {
      portDiscoveryCmds.push(
        `show gpon onu state gpon-olt_1/3/${p}`,
        `show running-config interface gpon-olt_1/3/${p}`
      );
    }
    const discRes = await executeTelnetSession({
      host,
      port,
      username,
      password,
      enablePassword,
      commands: portDiscoveryCmds,
      timeoutMs: 32000,
    });
    if (discRes.reachable && discRes.output.trim()) {
      extraOutput += '\n' + discRes.output;
      const mergedText = `${combinedOutputSoFar}\n${extraOutput}`;
      parsedCfg = parseZteRunningConfig(mergedText);
      parsedStates = parseZteOnuStateOutput(mergedText);
      baseinfoMap = parseZteOnuBaseinfoOutput(mergedText);
    }
  }

  // Step B: Identify all active PON ports and all ONU coordinates (`1/B/P:I`) known across state, baseinfo, and config
  const allPorts = new Set<string>();
  const allOnuCoords = new Map<string, { board: number; port: number; onuIndex: number }>();

  for (const st of parsedStates) {
    const m = st.fullInterface.match(/(\d+)\/(\d+)\/(\d+):(\d+)/);
    if (!m) continue;
    const b = parseInt(m[2], 10);
    const p = parseInt(m[3], 10);
    const idx = parseInt(m[4], 10);
    allPorts.add(`1/${b}/${p}`);
    allOnuCoords.set(`1/${b}/${p}:${idx}`, { board: b, port: p, onuIndex: idx });
  }
  for (const [key, bi] of baseinfoMap.entries()) {
    allPorts.add(`1/${bi.board}/${bi.port}`);
    allOnuCoords.set(key, { board: bi.board, port: bi.port, onuIndex: bi.onuIndex });
  }
  for (const o of parsedCfg.onus) {
    allPorts.add(`1/${o.board}/${o.port}`);
    allOnuCoords.set(`1/${o.board}/${o.port}:${o.onuIndex}`, {
      board: o.board,
      port: o.port,
      onuIndex: o.onuIndex,
    });
  }

  // Check which ports or ONUs still need their `interface gpon-olt_1/B/P` or `interface gpon-onu_1/B/P:I` config
  const cfgByKey = new Map(
    parsedCfg.onus.map((o) => [`1/${o.board}/${o.port}:${o.onuIndex}`, o])
  );
  const dbByKey = new Map(
    existingOnusInDb
      .filter((u) => u.olt_id === oltId && u.is_authorized && u.onu_index !== null)
      .map((u) => [`1/${u.board}/${u.port}:${u.onu_index}`, u])
  );

  const portsNeedingOltConfig = new Set<string>();
  const onusNeedingDetailConfig: Array<{ board: number; port: number; onuIndex: number }> = [];

  for (const [key, coord] of allOnuCoords.entries()) {
    const cfgOnu = cfgByKey.get(key);
    const dbOnu = dbByKey.get(key);
    const biOnu = baseinfoMap.get(key);

    const hasRealSn =
      (cfgOnu && !cfgOnu.serialNumber.startsWith('ONU-')) ||
      (biOnu && !biOnu.serialNumber.startsWith('ONU-')) ||
      (dbOnu && !dbOnu.serial_number.startsWith('ONU-'));

    const hasRealName =
      (cfgOnu && !cfgOnu.name.startsWith('ONU-')) ||
      (dbOnu && dbOnu.customer_name && !dbOnu.customer_name.startsWith('ONU-'));

    if (!hasRealSn) {
      portsNeedingOltConfig.add(`1/${coord.board}/${coord.port}`);
    }
    if (!hasRealSn || !hasRealName || !cfgOnu?.pppoeUsername) {
      onusNeedingDetailConfig.push(coord);
    }
  }

  const targetedCmds: string[] = [];
  for (const portCoord of allPorts) {
    if (
      portsNeedingOltConfig.has(portCoord) ||
      !new RegExp(`interface\\s+gpon-olt_${portCoord}\\b`, 'i').test(
        `${combinedOutputSoFar}\n${extraOutput}`
      )
    ) {
      targetedCmds.push(
        `show running-config interface gpon-olt_${portCoord}`,
        `show gpon onu baseinfo gpon-olt_${portCoord}`
      );
    }
    targetedCmds.push(`show pon power onu-rx gpon-olt_${portCoord}`);
  }

  // Query individual ONU running-config & detail-info for up to 35 ONUs per batch
  for (const coord of onusNeedingDetailConfig.slice(0, 35)) {
    const onuIf = `gpon-onu_1/${coord.board}/${coord.port}:${coord.onuIndex}`;
    targetedCmds.push(
      `show running-config interface ${onuIf}`,
      `show onu running config ${onuIf}`,
      `show gpon onu detail-info ${onuIf}`,
      `show gpon remote-onu pppoe ${onuIf}`,
      `show gpon remote-onu wan-ip ${onuIf}`
    );
  }

  if (targetedCmds.length > 0) {
    const targetRes = await executeTelnetSession({
      host,
      port,
      username,
      password,
      enablePassword,
      commands: targetedCmds,
      timeoutMs: 35000,
    });
    if (targetRes.reachable && targetRes.output.trim()) {
      extraOutput += '\n' + targetRes.output;
    }
  }

  return extraOutput;
}

/**
 * Shared state builder that merges parsed `#show running-config`, `show card`,
 * `show gpon onu state`, and `show gpon onu uncfg` into `SmartOltDatabaseState`.
 */
function applyRunningConfigAndLiveTelemetryToState(params: {
  state: SmartOltDatabaseState;
  oltId: number;
  rawConfig: string;
  rawUncfgOutput?: string;
  rawStateOutput?: string;
  rawCardOutput?: string;
  rawTelemetryOutput?: string;
  sourceLabel?: string;
}): {
  nextState: SmartOltDatabaseState;
  summary: {
    vlans: number;
    uplinks: number;
    onus: number;
    uncfgOnus: number;
    cards: number;
  };
} {
  const {
    state,
    oltId,
    rawConfig,
    rawUncfgOutput = '',
    rawStateOutput = '',
    rawCardOutput = '',
    rawTelemetryOutput = '',
    sourceLabel = 'Live Telnet Sync',
  } = params;

  const olt = state.olts.find((o) => o.id === oltId) || state.olts[0];
  const combinedRawText = `${rawConfig}\n${rawStateOutput}\n${rawTelemetryOutput}`;
  const parsed = parseZteRunningConfig(combinedRawText);
  const parsedStates = parseZteOnuStateOutput(combinedRawText);
  const baseinfoMap = parseZteOnuBaseinfoOutput(combinedRawText);
  const multiDetailsMap = parseZteMultiOnuDetailInfo(combinedRawText);
  const parsedUncfg = parseZteUncfgOutput(`${rawUncfgOutput}\n${rawConfig}`);
  const extraCards = rawCardOutput ? parseZteCardOutput(rawCardOutput) : [];
  const powerRxMap = parseZtePonPowerRxTable(combinedRawText);
  const wanIpMap = parseZteMultiWanIpOutput(combinedRawText);

  const stateByIf = new Map<string, (typeof parsedStates)[number]>();
  for (const st of parsedStates) {
    stateByIf.set(st.fullInterface.toLowerCase(), st);
  }

  // Ensure any ONU index reported by `show gpon onu state` is also in `parsed.onus`
  // so no occupied ONU index on the OLT can ever be overlooked!
  const parsedOnuKeys = new Set(
    parsed.onus.map((o) => `1/${o.board}/${o.port}:${o.onuIndex}`)
  );
  for (const st of parsedStates) {
    const m = st.fullInterface.match(/(\d+)\/(\d+)\/(\d+):(\d+)/);
    if (!m) continue;
    const board = parseInt(m[2], 10);
    const port = parseInt(m[3], 10);
    const onuIndex = parseInt(m[4], 10);
    const key = `1/${board}/${port}:${onuIndex}`;
    const fullIfKey = `gpon-onu_1/${board}/${port}:${onuIndex}`.toLowerCase();
    const bi = baseinfoMap.get(key);
    const det = multiDetailsMap.get(fullIfKey);

    if (!parsedOnuKeys.has(key)) {
      parsedOnuKeys.add(key);
      const prevMatch = state.onus.find(
        (u) =>
          u.olt_id === oltId &&
          u.board === board &&
          u.port === port &&
          u.onu_index === onuIndex
      );
      const resolvedSn =
        bi?.serialNumber ||
        det?.serialNumber ||
        (prevMatch && !prevMatch.serial_number.startsWith('ONU-')
          ? prevMatch.serial_number
          : null) ||
        `ONU-${board}-${port}-${onuIndex}`;
      const resolvedName =
        det?.name ||
        (prevMatch?.customer_name && !prevMatch.customer_name.startsWith('ONU-')
          ? prevMatch.customer_name
          : null) ||
        (resolvedSn.startsWith('ONU-') ? resolvedSn : `ONU-${resolvedSn}`);

      parsed.onus.push({
        board,
        port,
        onuIndex,
        onuType: bi?.onuType || prevMatch?.onu_type || 'ALL',
        serialNumber: resolvedSn,
        name: resolvedName,
        description: prevMatch?.address || 'none',
        tcontProfile: 'SMARTOLT-1G-UP',
        trafficProfile: 'SMARTOLT-1G-DOWN',
        vlanId: 101,
        extraFlowVlans: [],
        pppoeUsername: prevMatch?.pppoe_username || null,
        pppoePassword: prevMatch?.pppoe_password || null,
        tr069Enabled: prevMatch?.config_method === 'TR069',
        tr069AcsUrl: null,
        wanRemoteRestrictedIp: null,
      });
    }
  }

  const nowStr = formatJakartaDateTimeFull(Date.now());

  // 1. Cards
  const otherCards = state.olt_cards.filter((c) => c.olt_id !== oltId);
  const mergedCardList = extraCards.length > 0 ? extraCards : parsed.cards;
  const newCards: OltCardRecord[] =
    mergedCardList.length > 0
      ? mergedCardList.map((c, idx) => ({
          id: oltId * 1000 + c.slot + idx,
          olt_id: oltId,
          slot: c.slot,
          type: c.type,
          real_type: c.realType,
          ports: c.ports,
          sw_version: c.swVersion,
          status: c.status === 'Offline' ? 'Offline' : 'Online',
          role: c.role,
          updated_at: nowStr,
        }))
      : [
          {
            id: oltId * 1000 + 3,
            olt_id: oltId,
            slot: 3,
            type: 'GTGH',
            real_type: 'GTGH',
            ports: 16,
            sw_version: 'V2.1.0',
            status: 'Online',
            role: 'Main',
            updated_at: nowStr,
          },
          {
            id: oltId * 1000 + 10,
            olt_id: oltId,
            slot: 10,
            type: 'SCXM',
            real_type: 'SCXM',
            ports: null,
            sw_version: 'V2.1.0',
            status: 'Online',
            role: 'Main',
            updated_at: nowStr,
          },
          {
            id: oltId * 1000 + 19,
            olt_id: oltId,
            slot: 19,
            type: 'HUVQ',
            real_type: 'HUVQ',
            ports: 4,
            sw_version: 'V2.1.0',
            status: 'Online',
            role: 'Main',
            updated_at: nowStr,
          },
        ];

  // 2. VLANs (preserve user-configured flags such as used_for_mgmt_tr069_voip & service_type)
  const otherVlans = state.vlans.filter((v) => v.olt_id !== oltId);
  const existingOltVlans = state.vlans.filter((v) => v.olt_id === oltId);
  const existingVlanByVid = new Map(existingOltVlans.map((v) => [v.vlan_id, v]));
  const parsedVlanRows: VlanRecord[] = parsed.vlans.map((v) => {
    const prevVlan = existingVlanByVid.get(v.vlanId);
    const onuCount = parsed.onus.filter((o) => o.vlanId === v.vlanId).length;
    const vlanLabel =
      v.vlanId === 101 && (!v.name || v.name === 'VLAN0101')
        ? 'PPPOE'
        : v.name;
    const isMgmtByPattern = v.vlanId === 100 || /tr069|mgmt|mjmt|voip/i.test(v.name);
    const isMgmt = prevVlan ? prevVlan.used_for_mgmt_tr069_voip : isMgmtByPattern;
    return {
      id: prevVlan?.id || oltId * 10000 + v.vlanId,
      olt_id: oltId,
      vlan_id: v.vlanId,
      name: prevVlan?.name && prevVlan.name !== `VLAN_${v.vlanId}` ? prevVlan.name : vlanLabel,
      description: prevVlan?.description || vlanLabel,
      default_for:
        prevVlan?.default_for ||
        (isMgmt
          ? 'Mgmt (TR069 & VoIP Only)'
          : v.vlanId === 101
          ? 'PPPoE / HSI'
          : 'None selected'),
      used_for_mgmt_tr069_voip: isMgmt,
      used_for_iptv: prevVlan ? prevVlan.used_for_iptv : false,
      dhcp_snooping:
        prevVlan?.dhcp_snooping ??
        /ip\s+dhcp\s+snooping\s+control-port\s+enable/i.test(rawConfig),
      lan_to_lan: prevVlan ? prevVlan.lan_to_lan : false,
      onus_count: onuCount,
      service_type: isMgmt
        ? 'TR069_MGMT'
        : prevVlan?.service_type ||
          (v.vlanId === 120 || v.vlanId === 140 ? 'HOTSPOT_BRIDGE' : 'PPPOE'),
      svlan_id: prevVlan?.svlan_id ?? null,
      is_default: isMgmt ? false : prevVlan?.is_default ?? (v.vlanId === 101 || v.vlanId === 111),
      enable_nat: prevVlan?.enable_nat ?? !isMgmtByPattern,
    };
  });
  // Preserve existing VLANs for this OLT if parsed.vlans was partial
  const newVlanIds = new Set(parsedVlanRows.map((v) => v.vlan_id));
  const newVlans: VlanRecord[] = [
    ...parsedVlanRows,
    ...existingOltVlans.filter((v) => !newVlanIds.has(v.vlan_id)),
  ];

  // 3. Uplink Ports (preserve existing IDs & optical telemetry per interface name)
  const otherUplinks = state.uplink_ports.filter((u) => u.olt_id !== oltId);
  const prevOltUplinksByName = new Map(
    state.uplink_ports
      .filter((u) => u.olt_id === oltId)
      .map((u) => [u.name.toLowerCase(), u])
  );
  const newUplinks: UplinkPortRecord[] =
    parsed.uplinks.length > 0
      ? parsed.uplinks.map((u, idx) => {
          const prevUp = prevOltUplinksByName.get(u.name.toLowerCase());
          const isXgei = u.name.toLowerCase().startsWith('xgei');
          const isSmartgroup = u.name.toLowerCase().startsWith('smartgroup');
          return {
            id: prevUp?.id || oltId * 100 + idx + 1,
            olt_id: oltId,
            name: u.name,
            description: u.description || prevUp?.description || '',
            type: prevUp?.type || 'Fiber',
            admin_state: u.adminState || prevUp?.admin_state || 'Enabled',
            status:
              u.adminState === 'Disabled'
                ? 'Down'
                : isXgei || isSmartgroup
                ? '10G-FullD'
                : '1G-FullD',
            negotiation: u.speed || prevUp?.negotiation || (isXgei ? 'Forced 10G-FullD' : 'Auto'),
            mtu: prevUp?.mtu || 1600,
            wavelength: prevUp?.wavelength || (isXgei ? '1310' : '16652'),
            signal_dbm: prevUp?.signal_dbm || (isXgei ? 'Tx: -4.85 / Rx: N/A' : ''),
            temp_c: prevUp?.temp_c || (isXgei ? '41.5' : 'N/A'),
            pvid_untag: u.pvidUntag,
            tagged_vlans: u.taggedVlans,
          };
        })
      : state.uplink_ports.filter((u) => u.olt_id === oltId);

  // 4. Configured ONUs (Non-Destructive Merge with existing authorized ONUs in state.onus)
  const otherOnus = state.onus.filter((o) => o.olt_id !== oltId);
  const claimedPrevIds = new Set<number>();
  const parsedConfiguredOnus: OnuRecord[] = parsed.onus.map((o) => {
    const matchedVlan = newVlans.find((v) => v.vlan_id === o.vlanId);
    const fullIfKey = `gpon-onu_1/${o.board}/${o.port}:${o.onuIndex}`.toLowerCase();
    const coordKey = `1/${o.board}/${o.port}:${o.onuIndex}`;
    const bi = baseinfoMap.get(coordKey);
    const det = multiDetailsMap.get(fullIfKey);

    const prevOnu =
      state.onus.find(
        (u) =>
          u.olt_id === oltId &&
          u.board === o.board &&
          u.port === o.port &&
          u.onu_index === o.onuIndex
      ) ||
      (!o.serialNumber.startsWith('ONU-')
        ? state.onus.find(
            (u) =>
              u.olt_id === oltId &&
              u.serial_number.toUpperCase() === o.serialNumber.toUpperCase()
          )
        : undefined);
    const assignedId =
      prevOnu?.id && !claimedPrevIds.has(prevOnu.id)
        ? prevOnu.id
        : buildDeterministicOnuId(oltId, o.board, o.port, o.onuIndex);
    claimedPrevIds.add(assignedId);
    const liveState = stateByIf.get(fullIfKey);
    const phaseState = liveState
      ? liveState.phaseState
      : det?.phaseState
      ? det.phaseState
      : parsedStates.length > 0
      ? prevOnu?.phase_state || 'OffLine'
      : prevOnu?.phase_state || 'working';

    const wanInfo = wanIpMap.get(fullIfKey);
    const liveRxDbm = powerRxMap.has(fullIfKey)
      ? powerRxMap.get(fullIfKey) ?? null
      : phaseState === 'working'
      ? prevOnu?.onu_rx_dbm ?? -21.85
      : null;

    const realWanIp =
      wanInfo && wanInfo.currentIp && wanInfo.currentIp !== '0.0.0.0'
        ? wanInfo.currentIp
        : prevOnu?.ip_address && prevOnu.ip_address !== '0.0.0.0'
        ? prevOnu.ip_address
        : wanInfo?.currentIp || null;

    // Never overwrite a real Serial Number or Customer Name with a fallback `ONU-` placeholder
    const bestSerial =
      (!o.serialNumber.startsWith('ONU-') ? o.serialNumber : null) ||
      bi?.serialNumber ||
      det?.serialNumber ||
      (prevOnu && !prevOnu.serial_number.startsWith('ONU-')
        ? prevOnu.serial_number
        : null) ||
      o.serialNumber;

    const bestCustomerName =
      (prevOnu?.customer_name && !prevOnu.customer_name.startsWith('ONU-')
        ? prevOnu.customer_name
        : null) ||
      (!o.name.startsWith('ONU-') ? o.name : null) ||
      det?.name ||
      o.name;

    const preservedAddress =
      prevOnu?.address &&
      prevOnu.address.trim() !== '' &&
      prevOnu.address.trim().toLowerCase() !== 'none'
        ? prevOnu.address
        : o.description === 'none'
        ? prevOnu?.address || ''
        : o.description;

    const cleanCfgType = normalizeOnuTypeValue(o.onuType);
    const cleanBiType = normalizeOnuTypeValue(bi?.onuType);
    const cleanPrevType = normalizeOnuTypeValue(prevOnu?.onu_type);

    return {
      id: assignedId,
      olt_id: oltId,
      pon_port_id: oltId * 100 + o.port,
      board: o.board,
      port: o.port,
      onu_index: o.onuIndex,
      serial_number: bestSerial,
      onu_type:
        cleanCfgType !== 'ALL'
          ? cleanCfgType
          : cleanBiType !== 'ALL'
          ? cleanBiType
          : cleanPrevType,
      is_authorized: true,
      customer_name: bestCustomerName,
      address: preservedAddress,
      contact: prevOnu?.contact || 'None',
      external_id: prevOnu?.external_id || bestSerial,
      zone_id: prevOnu ? prevOnu.zone_id : null,
      sector_id: prevOnu?.sector_id ?? null,
      odb_id: prevOnu ? prevOnu.odb_id : null,
      odb_port: prevOnu ? prevOnu.odb_port : o.onuIndex,
      vlan_id: matchedVlan ? matchedVlan.id : prevOnu?.vlan_id || o.vlanId,
      attached_vlan_ids:
        prevOnu?.attached_vlan_ids && prevOnu.attached_vlan_ids.length > 0
          ? prevOnu.attached_vlan_ids
          : Array.from(new Set([o.vlanId, ...o.extraFlowVlans].filter(Boolean))),
      speed_profile_id: prevOnu?.speed_profile_id || 1,
      tcont_profile_id: prevOnu?.tcont_profile_id || 1,
      onu_mode: prevOnu?.onu_mode || 'Routing',
      wan_mode: prevOnu?.wan_mode || 'PPPOE',
      config_method: o.tr069Enabled ? 'TR069' : prevOnu?.config_method || 'OMCI',
      wan_remote_access: o.wanRemoteRestrictedIp
        ? 'Enabled only from NOC subnet'
        : prevOnu?.wan_remote_access || 'Enabled from everywhere in the internet',
      wan_remote_allowed_subnet:
        o.wanRemoteRestrictedIp || prevOnu?.wan_remote_allowed_subnet || '0.0.0.0/0',
      tr069_profile_id:
        prevOnu?.tr069_profile_id !== undefined ? prevOnu.tr069_profile_id : 1,
      tr069_interface: prevOnu?.tr069_interface || 'MGMT_IP',
      tr069_mgmt_vlan_id: o.tr069VlanId || prevOnu?.tr069_mgmt_vlan_id || null,
      tr069_status:
        o.tr069Enabled || prevOnu?.config_method === 'TR069'
          ? 'ACTIVE_INFORMING'
          : prevOnu?.tr069_status || 'DISABLED',
      tr069_last_inform: o.tr069Enabled ? nowStr : prevOnu?.tr069_last_inform || null,
      voip_enabled: o.voipEnabled || prevOnu?.voip_enabled || false,
      mgmt_ip_mode: prevOnu?.mgmt_ip_mode || (o.tr069VlanId ? 'DHCP' : 'INACTIVE'),
      mgmt_ip: prevOnu?.mgmt_ip || null,
      mgmt_subnet_mask: prevOnu?.mgmt_subnet_mask || null,
      mgmt_gateway: prevOnu?.mgmt_gateway || null,
      mgmt_keep_service_port: prevOnu?.mgmt_keep_service_port ?? true,
      mgmt_allow_remote_access: prevOnu?.mgmt_allow_remote_access ?? false,
      wifi_ssid: prevOnu?.wifi_ssid || null,
      wifi_password: prevOnu?.wifi_password || null,
      pppoe_username:
        o.pppoeUsername ||
        wanInfo?.username ||
        prevOnu?.pppoe_username ||
        bestCustomerName,
      pppoe_password:
        o.pppoePassword ||
        wanInfo?.password ||
        prevOnu?.pppoe_password ||
        'jetcyber',
      hotspot_bridge_vlan: o.extraFlowVlans[0] || prevOnu?.hotspot_bridge_vlan || null,
      enable_nat:
        prevOnu?.enable_nat ??
        o.natEnabled ??
        (matchedVlan ? matchedVlan.enable_nat : true),
      admin_state: liveState ? liveState.adminState : det?.adminState || 'ENABLED',
      phase_state: phaseState,
      onu_rx_dbm: phaseState === 'working' ? liveRxDbm : null,
      onu_tx_dbm: phaseState === 'working' ? prevOnu?.onu_tx_dbm ?? 2.35 : null,
      olt_rx_dbm: phaseState === 'working' ? prevOnu?.olt_rx_dbm ?? -25.4 : null,
      distance_m: det?.distanceM || prevOnu?.distance_m || 540,
      temperature_c: 41,
      ip_address: phaseState === 'working' ? realWanIp : null,
      firmware_ver: 'V2.1.0',
      auth_date_label: prevOnu?.auth_date_label || det?.lastAuthTime?.slice(0, 10) || nowStr.slice(0, 10),
      last_online_at:
        phaseState === 'working'
          ? nowStr
          : det?.lastAuthTime || prevOnu?.last_online_at || nowStr,
      last_offline_reason:
        phaseState === 'LOS'
          ? 'LOS'
          : phaseState === 'DyingGasp'
          ? 'Power Fail'
          : phaseState === 'OffLine'
          ? det?.lastOfflineReason || 'Offline'
          : 'None',
    };
  });

  // Preserve any existing authorized ONU in `state.onus` for this OLT that wasn't in `parsedConfiguredOnus`
  // so a partial Telnet output can NEVER wipe out existing configured ONUs!
  const coveredCoords = new Set(
    parsedConfiguredOnus.map((u) => `${u.board}:${u.port}:${u.onu_index}`)
  );
  const coveredSns = new Set(
    parsedConfiguredOnus.map((u) => u.serial_number.toUpperCase())
  );
  const preservedExistingOnus = state.onus.filter(
    (u) =>
      u.olt_id === oltId &&
      u.is_authorized &&
      !coveredCoords.has(`${u.board}:${u.port}:${u.onu_index}`) &&
      !coveredSns.has(u.serial_number.toUpperCase())
  );
  const configuredOnus: OnuRecord[] = [
    ...parsedConfiguredOnus,
    ...preservedExistingOnus,
  ];

  // 5. Unconfigured ONUs from `show gpon onu uncfg`
  const prevUncfgMap = new Map(
    state.onus
      .filter((u) => u.olt_id === oltId && !u.is_authorized)
      .map((u) => [u.serial_number.toUpperCase(), u])
  );
  const configuredSnSet = new Set(configuredOnus.map((o) => o.serial_number.toUpperCase()));
  const uncfgOnus: OnuRecord[] = [];
  const discoveredNowIso = new Date().toISOString();
  for (let i = 0; i < parsedUncfg.length; i++) {
    const d = parsedUncfg[i];
    const snUp = d.serialNumber.toUpperCase();
    if (configuredSnSet.has(snUp)) continue;
    configuredSnSet.add(snUp);
    const prevUncfg = prevUncfgMap.get(snUp);
    uncfgOnus.push({
      id: prevUncfg?.id || Date.now() + i + 5000,
      olt_id: oltId,
      pon_port_id: oltId * 100 + d.port,
      board: d.slot,
      port: d.port,
      onu_index: null,
      serial_number: d.serialNumber,
      onu_type: d.onuModel || 'ALL',
      is_authorized: false,
      customer_name: null,
      address: null,
      external_id: d.serialNumber,
      zone_id: null,
      odb_id: null,
      odb_port: null,
      vlan_id: newVlans.find((v) => v.is_default)?.id || newVlans[0]?.id || null,
      speed_profile_id: 1,
      tcont_profile_id: 1,
      onu_mode: 'Routing',
      wan_mode: 'PPPOE',
      config_method: 'OMCI',
      wan_remote_access: 'Enabled from everywhere in the internet',
      wan_remote_allowed_subnet: '0.0.0.0/0',
      tr069_profile_id: 1,
      tr069_status: 'DISABLED',
      tr069_last_inform: null,
      wifi_ssid: null,
      wifi_password: null,
      pppoe_username: null,
      pppoe_password: null,
      hotspot_bridge_vlan: null,
      admin_state: 'ENABLED',
      phase_state: 'Unconfigured',
      onu_rx_dbm: -21.5,
      onu_tx_dbm: 2.3,
      olt_rx_dbm: -24.8,
      distance_m: 480,
      temperature_c: 40,
      ip_address: null,
      firmware_ver: d.firmwareVersion || 'V2.1.0',
      detected_ago: prevUncfg?.detected_ago || discoveredNowIso,
      last_online_at: prevUncfg?.last_online_at || discoveredNowIso,
      last_offline_reason: 'Waiting Authorization',
    });
  }

  // 6. 16 PON Ports on Slot 3 GTGH
  const otherPonPorts = state.pon_ports.filter((p) => p.olt_id !== oltId);
  const newPonPorts: PonPortRecord[] = Array.from({ length: 16 }, (_, idx) => {
    const portNum = idx + 1;
    const portOnus = configuredOnus.filter((o) => o.port === portNum);
    const onlinePortOnus = portOnus.filter((o) => o.phase_state === 'working');
    return {
      id: oltId * 100 + portNum,
      olt_id: oltId,
      rack: 1,
      shelf: 3,
      slot: 3,
      port_number: portNum,
      interface_name: `gpon-olt_1/3/${portNum}`,
      board_model: 'GTGH',
      description: `PON 1/3/${portNum}`,
      admin_state: 'ENABLED',
      oper_status: portOnus.length > 0 ? 'Up' : 'Up',
      online_onus: onlinePortOnus.length,
      total_onus: portOnus.length,
      avg_signal_dbm: portOnus.length > 0 ? -22.4 : null,
      tx_power_dbm: 10.5,
      max_onu_capacity: 128,
    };
  });

  // 7. Update OLT last_polled_at & status
  const updatedOlts = state.olts.map((o) =>
    o.id === oltId
      ? {
          ...o,
          status: 'ONLINE' as const,
          last_polled_at: nowStr,
        }
      : o
  );

  const nextState: SmartOltDatabaseState = {
    ...state,
    olts: updatedOlts,
    olt_cards: [...otherCards, ...newCards],
    vlans: [...otherVlans, ...newVlans],
    uplink_ports: [...otherUplinks, ...newUplinks],
    pon_ports: [...otherPonPorts, ...newPonPorts],
    onus: [...otherOnus, ...configuredOnus, ...uncfgOnus],
    provisioning_logs: [
      {
        id: Date.now(),
        olt_id: oltId,
        onu_id: null,
        serial_number: 'OLT-SYNC',
        action_type: 'RESYNC_CONFIG',
        interface_target: olt?.name || `OLT-${oltId}`,
        summary_text: `${sourceLabel}: Synced ${newVlans.length} VLANs, ${configuredOnus.length} Configured ONUs, ${uncfgOnus.length} Unconfigured ONUs, ${newUplinks.length} Uplinks`,
        cli_script: `show card\nshow gpon onu uncfg\nshow gpon onu state\nshow running-config`,
        olt_response: `[OK - Synced ${rawConfig.length} bytes to ${activeDbEngine}]`,
        execution_status: 'SUCCESS',
        executed_by: 'likhin',
        duration_ms: 320,
        created_at: 'Just now',
      },
      ...state.provisioning_logs,
    ],
  };

  return {
    nextState,
    summary: {
      vlans: newVlans.length,
      uplinks: newUplinks.length,
      onus: configuredOnus.length,
      uncfgOnus: uncfgOnus.length,
      cards: newCards.length,
    },
  };
}

// ============================================================================
// 3. CRYPTOGRAPHIC SESSION, SCRYPT HASHING, RATE LIMIT & RBAC ENGINE (/api/*)
// ============================================================================
const SESSION_COOKIE_NAME = 'smartolt_sid';
const SESSION_TTL_MS = 30 * 60 * 1000; // 30 menit sliding idle timeout (sinkron client & server)
const SESSION_MAX_LIFETIME_MS = 24 * 3600 * 1000; // 24 jam batas absolut umur sesi
const MAX_FAILED_LOGIN_ATTEMPTS = 5;
const LOGIN_LOCKOUT_MS = 60 * 1000; // 60 detik penguncian setelah 5x gagal login
const MASKED_SECRET = '••••••••';

interface LoginAttemptRecord {
  count: number;
  firstFailedAt: number;
  lockedUntil: number;
}

const loginAttemptsByKey = new Map<string, LoginAttemptRecord>();
const apiRateLimitsByKey = new Map<string, { count: number; windowStart: number }>();

function hashSessionToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

/**
 * Hash password menggunakan scrypt + random 16-byte salt (`scrypt$<saltHex>$<hashHex>`).
 */
function hashPasswordScrypt(plainPassword: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(plainPassword), salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

function isScryptHash(val?: string | null): boolean {
  return typeof val === 'string' && /^scrypt\$[a-f0-9]{32}\$[a-f0-9]{128}$/i.test(val);
}

/**
 * Pastikan seluruh user memiliki hash password scrypt (migrasi otomatis dari placeholder/plaintext).
 */
function bootstrapAndHashUsers(rawUsers?: AppUserRecord[]): AppUserRecord[] {
  const source =
    Array.isArray(rawUsers) && rawUsers.length > 0 ? rawUsers : DEFAULT_APP_USERS;
  return source.map((u) => {
    if (isScryptHash(u.password)) return u;
    const plain =
      !u.password || u.password === MASKED_SECRET
        ? u.id === 1 || u.username.toLowerCase() === 'likhin'
          ? DEFAULT_ADMIN_PASSWORD
          : crypto.randomBytes(16).toString('hex')
        : u.password;
    return {
      ...u,
      password: hashPasswordScrypt(plain),
    };
  });
}

/**
 * Verifikasi password secara constant-time (mendukung hash scrypt maupun migrasi plaintext lama).
 */
function timingSafePasswordEqual(inputPwd: string, storedPwd: string): boolean {
  if (isScryptHash(storedPwd)) {
    const [, salt, expectedHex] = storedPwd.split('$');
    const derived = crypto.scryptSync(String(inputPwd), salt, 64);
    const expectedBuf = Buffer.from(expectedHex, 'hex');
    if (derived.length !== expectedBuf.length) return false;
    return crypto.timingSafeEqual(derived, expectedBuf);
  }
  const hashA = crypto.createHash('sha256').update(String(inputPwd)).digest();
  const hashB = crypto.createHash('sha256').update(String(storedPwd)).digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

/**
 * Rate limiter umum untuk endpoint sensitif (Telnet, Backup, DB Config) per IP socket.
 */
function checkApiRateLimit(
  req: express.Request,
  bucket: string,
  maxRequests: number,
  windowMs: number
): boolean {
  const now = Date.now();
  if (apiRateLimitsByKey.size > 4000) {
    for (const [k, v] of apiRateLimitsByKey.entries()) {
      if (now - v.windowStart > windowMs) apiRateLimitsByKey.delete(k);
    }
  }
  const socketIp = req.socket.remoteAddress || 'unknown';
  const key = `${bucket}:${socketIp}`;
  const entry = apiRateLimitsByKey.get(key);
  if (!entry || now - entry.windowStart > windowMs) {
    apiRateLimitsByKey.set(key, { count: 1, windowStart: now });
    return true;
  }
  if (entry.count >= maxRequests) {
    return false;
  }
  entry.count++;
  return true;
}

function parseCookies(cookieHeader?: string): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      try {
        out[k] = decodeURIComponent(v);
      } catch {
        out[k] = v;
      }
    }
  }
  return out;
}

function extractSessionToken(req: express.Request): string | null {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.toLowerCase().startsWith('bearer ')) {
    const bearer = authHeader.slice(7).trim();
    if (bearer.length >= 32) return bearer;
  }
  const headerToken = req.headers['x-session-token'];
  if (typeof headerToken === 'string' && headerToken.trim().length >= 32) {
    return headerToken.trim();
  }
  const cookies = parseCookies(req.headers.cookie);
  if (cookies[SESSION_COOKIE_NAME] && cookies[SESSION_COOKIE_NAME].length >= 32) {
    return cookies[SESSION_COOKIE_NAME];
  }
  return null;
}

function isHttpsRequest(req: express.Request): boolean {
  return (
    req.secure ||
    String(req.headers['x-forwarded-proto'] || '').toLowerCase() === 'https'
  );
}

function setSessionCookie(
  req: express.Request,
  res: express.Response,
  rawToken: string
): void {
  const maxAgeSec = Math.floor(SESSION_TTL_MS / 1000);
  const https = isHttpsRequest(req);
  const cookieAttrs = https
    ? `; HttpOnly; Secure; SameSite=None; Partitioned; Path=/; Max-Age=${maxAgeSec}`
    : `; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAgeSec}`;
  res.setHeader(
    'Set-Cookie',
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(rawToken)}${cookieAttrs}`
  );
}

function clearSessionCookie(req: express.Request, res: express.Response): void {
  const https = isHttpsRequest(req);
  const cookieAttrs = https
    ? '; HttpOnly; Secure; SameSite=None; Partitioned; Path=/; Max-Age=0'
    : '; HttpOnly; SameSite=Lax; Path=/; Max-Age=0';
  res.setHeader('Set-Cookie', `${SESSION_COOKIE_NAME}=${cookieAttrs}`);
}

interface AuthSessionRow {
  token_hash: string;
  user_id: number;
  username: string;
  role: string;
  ip_address: string;
  user_agent: string;
  created_at: number;
  last_seen_at: number;
  expires_at: number;
}

function createServerSessionForUser(
  user: AppUserRecord,
  req: express.Request
): { rawToken: string; sessionRow: AuthSessionRow } {
  const now = Date.now();
  // Clean expired sessions opportunistically
  sqliteDb
    .prepare(`DELETE FROM auth_sessions WHERE expires_at <= ?`)
    .run(now);

  const rawToken = crypto.randomBytes(32).toString('hex');
  const tokenHash = hashSessionToken(rawToken);
  const ip =
    (req.headers['x-forwarded-for'] as string)?.split(',')[0]?.trim() ||
    req.socket.remoteAddress ||
    'unknown';
  const ua = String(req.headers['user-agent'] || 'unknown').slice(0, 250);
  const expiresAt = now + SESSION_TTL_MS;

  const sessionRow: AuthSessionRow = {
    token_hash: tokenHash,
    user_id: user.id,
    username: user.username,
    role: user.role,
    ip_address: ip,
    user_agent: ua,
    created_at: now,
    last_seen_at: now,
    expires_at: expiresAt,
  };

  sqliteDb
    .prepare(
      `INSERT INTO auth_sessions (
        token_hash, user_id, username, role, ip_address, user_agent, created_at, last_seen_at, expires_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      sessionRow.token_hash,
      sessionRow.user_id,
      sessionRow.username,
      sessionRow.role,
      sessionRow.ip_address,
      sessionRow.user_agent,
      sessionRow.created_at,
      sessionRow.last_seen_at,
      sessionRow.expires_at
    );

  return { rawToken, sessionRow };
}

async function resolveActiveSessionUser(
  req: express.Request,
  options: { touchActivity?: boolean } = {}
): Promise<{
  sessionRow: AuthSessionRow;
  user: AppUserRecord;
  state: SmartOltDatabaseState;
} | null> {
  const rawToken = extractSessionToken(req);
  if (!rawToken) return null;

  const now = Date.now();
  const tokenHash = hashSessionToken(rawToken);

  const row = sqliteDb
    .prepare(
      `SELECT * FROM auth_sessions WHERE token_hash = ? AND expires_at > ?`
    )
    .get(tokenHash, now) as AuthSessionRow | undefined;

  if (!row || now - row.created_at > SESSION_MAX_LIFETIME_MS) {
    sqliteDb
      .prepare(`DELETE FROM auth_sessions WHERE token_hash = ?`)
      .run(tokenHash);
    return null;
  }

  const state = await loadDatabaseState();
  const users = bootstrapAndHashUsers(state.users);
  const user = users.find((u) => u.id === row.user_id && u.is_active);
  if (!user) {
    sqliteDb
      .prepare(`DELETE FROM auth_sessions WHERE token_hash = ?`)
      .run(tokenHash);
    return null;
  }

  // Only extend sliding idle expiry on real user activity (never on background polls/heartbeats)
  if (options.touchActivity !== false) {
    const nextExpires = Math.min(
      now + SESSION_TTL_MS,
      row.created_at + SESSION_MAX_LIFETIME_MS
    );
    sqliteDb
      .prepare(
        `UPDATE auth_sessions SET last_seen_at = ?, expires_at = ?, role = ?, username = ? WHERE token_hash = ?`
      )
      .run(now, nextExpires, user.role, user.username, tokenHash);

    row.last_seen_at = now;
    row.expires_at = nextExpires;
  }

  row.role = user.role;
  row.username = user.username;

  return { sessionRow: row, user, state };
}

function sanitizeUserForClient(u: AppUserRecord): AppUserRecord {
  return {
    ...u,
    password: MASKED_SECRET,
  };
}

/**
 * Sanitasi seluruh kredensial sensitif sebelum state dikirim ke browser.
 * - Password user & hash scrypt SELALU dimasking untuk semua role (termasuk ADMIN).
 * - Password OLT / SNMP / TR-069 dimasking untuk role non-ADMIN.
 */
function sanitizeStateForClient(
  state: SmartOltDatabaseState,
  role?: AppUserRecord['role'],
  currentUserId?: number
): SmartOltDatabaseState {
  const isAdmin = role === 'ADMIN';
  const safeUsers = isAdmin
    ? (state.users || []).map(sanitizeUserForClient)
    : typeof currentUserId === 'number'
      ? (state.users || [])
          .filter((u) => u.id === currentUserId)
          .map(sanitizeUserForClient)
      : [];
  const safeOlts = isAdmin
    ? state.olts
    : (state.olts || []).map((o) => ({
        ...o,
        olt_password: MASKED_SECRET,
        enable_password: MASKED_SECRET,
        snmp_read_community: MASKED_SECRET,
        snmp_write_community: MASKED_SECRET,
      }));
  const safeTr069 = isAdmin
    ? state.tr069_profiles
    : (state.tr069_profiles || []).map((t) => ({
        ...t,
        acs_password: MASKED_SECRET,
        connection_request_password: MASKED_SECRET,
      }));

  return {
    ...state,
    users: safeUsers,
    olts: safeOlts,
    tr069_profiles: safeTr069,
  };
}

type AuthedRequest = express.Request & {
  authUser?: AppUserRecord;
  authSession?: AuthSessionRow;
};

/**
 * Middleware helper untuk membatasi akses endpoint berdasarkan role RBAC.
 */
function requireRoles(...allowedRoles: AppUserRecord['role'][]) {
  return (req: express.Request, res: express.Response, next: express.NextFunction) => {
    const authUser = (req as AuthedRequest).authUser;
    if (!authUser || !allowedRoles.includes(authUser.role)) {
      res.status(403).json({
        ok: false,
        error: `Forbidden: Role ${authUser?.role || 'GUEST'} tidak memiliki izin untuk aksi ini.`,
      });
      return;
    }
    next();
  };
}

// POST /api/auth/login — Authenticate user and issue cryptographic session token
app.post('/api/auth/login', async (req, res) => {
  try {
    // Kunci rate-limit memakai socket IP + username agar spoofing header X-Forwarded-For tidak bisa bypass lockout
    const socketIp = req.socket.remoteAddress || 'unknown';
    const { username, password } = (req.body || {}) as {
      username?: string;
      password?: string;
    };
    const q = String(username || '').trim().toLowerCase();
    const pwd = String(password || '');
    const now = Date.now();

    if (loginAttemptsByKey.size > 2000) {
      for (const [k, v] of loginAttemptsByKey.entries()) {
        if (now - v.firstFailedAt > 5 * 60 * 1000 && v.lockedUntil <= now) {
          loginAttemptsByKey.delete(k);
        }
      }
    }

    const attemptKey = `${socketIp}:${q || '_'}`;
    const attempt = loginAttemptsByKey.get(attemptKey);

    if (attempt && attempt.lockedUntil > now) {
      const waitSec = Math.ceil((attempt.lockedUntil - now) / 1000);
      res.status(429).json({
        ok: false,
        error: `Terlalu banyak percobaan login gagal. Silakan tunggu ${waitSec} detik sebelum mencoba kembali.`,
      });
      return;
    }

    if (!q || !pwd) {
      res.status(400).json({
        ok: false,
        error: 'Username/Email dan Password wajib diisi.',
      });
      return;
    }

    const state = await loadDatabaseState();
    const users = bootstrapAndHashUsers(state.users);

    const candidate = users.find(
      (u) => u.username.toLowerCase() === q || u.email.toLowerCase() === q
    );

    const passwordMatched = candidate
      ? timingSafePasswordEqual(pwd, candidate.password)
      : false;

    if (!candidate || !passwordMatched) {
      const prev =
        attempt && now - attempt.firstFailedAt < 5 * 60 * 1000
          ? attempt
          : { count: 0, firstFailedAt: now, lockedUntil: 0 };
      const nextCount = prev.count + 1;
      const lockedUntil =
        nextCount >= MAX_FAILED_LOGIN_ATTEMPTS ? now + LOGIN_LOCKOUT_MS : 0;
      loginAttemptsByKey.set(attemptKey, {
        count: nextCount >= MAX_FAILED_LOGIN_ATTEMPTS ? 0 : nextCount,
        firstFailedAt: prev.firstFailedAt,
        lockedUntil,
      });

      res.status(401).json({
        ok: false,
        error:
          lockedUntil > 0
            ? 'Terlalu banyak percobaan login gagal. Akun dikunci sementara selama 60 detik.'
            : 'Username/Email atau Password tidak sesuai.',
      });
      return;
    }

    if (!candidate.is_active) {
      res.status(403).json({
        ok: false,
        error: 'Akun user ini sedang dinonaktifkan oleh Administrator.',
      });
      return;
    }

    // Clear failed attempts on success
    loginAttemptsByKey.delete(attemptKey);

    const jkt = new Date(now + 7 * 3600 * 1000);
    const nowWib = `${jkt.getUTCFullYear()}-${String(
      jkt.getUTCMonth() + 1
    ).padStart(2, '0')}-${String(jkt.getUTCDate()).padStart(2, '0')} ${String(
      jkt.getUTCHours()
    ).padStart(2, '0')}:${String(jkt.getUTCMinutes()).padStart(2, '0')}:${String(
      jkt.getUTCSeconds()
    ).padStart(2, '0')} WIB`;

    // Upgrade otomatis password plaintext lama ke hash scrypt saat login sukses
    const upgradedPassword = isScryptHash(candidate.password)
      ? candidate.password
      : hashPasswordScrypt(pwd);

    const updatedUser: AppUserRecord = {
      ...candidate,
      password: upgradedPassword,
      last_login_at: nowWib,
    };

    const nextState: SmartOltDatabaseState = {
      ...state,
      users: users.map((u) => (u.id === candidate.id ? updatedUser : u)),
    };
    await saveDatabaseState(nextState);

    const { rawToken, sessionRow } = createServerSessionForUser(
      updatedUser,
      req
    );
    setSessionCookie(req, res, rawToken);

    res.json({
      ok: true,
      authenticated: true,
      token: rawToken,
      sessionId: sessionRow.token_hash.slice(0, 12).toUpperCase(),
      expiresAt: sessionRow.expires_at,
      user: sanitizeUserForClient(updatedUser),
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: (err as Error).message });
  }
});

// GET /api/auth/session — Verify current session token without extending idle timeout
app.get('/api/auth/session', async (req, res) => {
  try {
    const resolved = await resolveActiveSessionUser(req, {
      touchActivity: false,
    });
    if (!resolved) {
      clearSessionCookie(req, res);
      res.status(401).json({
        ok: false,
        authenticated: false,
        error: 'Sesi berakhir otomatis karena tidak ada aktivitas atau token kadaluarsa.',
      });
      return;
    }

    const now = Date.now();
    res.json({
      ok: true,
      authenticated: true,
      sessionId: resolved.sessionRow.token_hash.slice(0, 12).toUpperCase(),
      expiresAt: resolved.sessionRow.expires_at,
      lastSeenAt: resolved.sessionRow.last_seen_at,
      idleTimeoutMs: SESSION_TTL_MS,
      remainingIdleMs: Math.max(0, resolved.sessionRow.expires_at - now),
      user: sanitizeUserForClient(resolved.user),
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: (err as Error).message });
  }
});

// POST /api/auth/keepalive — Slide idle session TTL when user shows real UI activity
app.post('/api/auth/keepalive', async (req, res) => {
  try {
    const resolved = await resolveActiveSessionUser(req, {
      touchActivity: true,
    });
    if (!resolved) {
      clearSessionCookie(req, res);
      res.status(401).json({
        ok: false,
        authenticated: false,
        error: 'Sesi berakhir otomatis karena tidak ada aktivitas selama 30 menit.',
      });
      return;
    }

    // Only refresh cookie if request used cookie auth (never let a Bearer tab overwrite another tab's cookie)
    const usedBearer = Boolean(
      req.headers.authorization &&
        req.headers.authorization.toLowerCase().startsWith('bearer ')
    );
    const rawToken = extractSessionToken(req);
    if (rawToken && !usedBearer) {
      setSessionCookie(req, res, rawToken);
    }

    res.json({
      ok: true,
      authenticated: true,
      sessionId: resolved.sessionRow.token_hash.slice(0, 12).toUpperCase(),
      expiresAt: resolved.sessionRow.expires_at,
      lastSeenAt: resolved.sessionRow.last_seen_at,
      idleTimeoutMs: SESSION_TTL_MS,
      remainingIdleMs: Math.max(0, resolved.sessionRow.expires_at - Date.now()),
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: (err as Error).message });
  }
});

// POST /api/auth/logout — Destroy active server session & clear cookie
app.post('/api/auth/logout', (req, res) => {
  try {
    const rawToken = extractSessionToken(req);
    if (rawToken) {
      const tokenHash = hashSessionToken(rawToken);
      sqliteDb
        .prepare(`DELETE FROM auth_sessions WHERE token_hash = ?`)
        .run(tokenHash);
    }
    clearSessionCookie(req, res);
    res.json({ ok: true, authenticated: false });
  } catch (err) {
    res.status(500).json({ ok: false, error: (err as Error).message });
  }
});

// POST /api/auth/switch-user — Admin-only session switch to preview/impersonate an active user securely
app.post('/api/auth/switch-user', async (req, res) => {
  try {
    if (!checkApiRateLimit(req, 'switch-user', 20, 60_000)) {
      res.status(429).json({ ok: false, error: 'Rate limit switch user tercapai.' });
      return;
    }
    const resolved = await resolveActiveSessionUser(req);
    if (!resolved || resolved.user.role !== 'ADMIN') {
      res.status(403).json({
        ok: false,
        error: 'Hanya Administrator yang memiliki izin untuk Switch User.',
      });
      return;
    }

    const { targetUserId } = (req.body || {}) as { targetUserId?: number };
    const users = bootstrapAndHashUsers(resolved.state.users);
    const targetUser = users.find(
      (u) => u.id === Number(targetUserId) && u.is_active
    );
    if (!targetUser) {
      res.status(404).json({
        ok: false,
        error: 'Target user tidak ditemukan atau tidak aktif.',
      });
      return;
    }

    // Revoke previous session token and issue a fresh token for targetUser
    sqliteDb
      .prepare(`DELETE FROM auth_sessions WHERE token_hash = ?`)
      .run(resolved.sessionRow.token_hash);

    const { rawToken, sessionRow } = createServerSessionForUser(
      targetUser,
      req
    );
    setSessionCookie(req, res, rawToken);

    res.json({
      ok: true,
      authenticated: true,
      token: rawToken,
      sessionId: sessionRow.token_hash.slice(0, 12).toUpperCase(),
      expiresAt: sessionRow.expires_at,
      user: sanitizeUserForClient(targetUser),
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: (err as Error).message });
  }
});

// POST /api/auth/change-password — Allow ALL authenticated user levels (ADMIN, OPERATOR, TECHNICIAN, VIEWER)
// to change their own password, and allow ADMIN to reset any user's password.
app.post('/api/auth/change-password', async (req, res) => {
  try {
    if (!checkApiRateLimit(req, 'change-password', 15, 60_000)) {
      res.status(429).json({
        ok: false,
        error: 'Terlalu banyak percobaan ubah password. Silakan tunggu sebentar.',
      });
      return;
    }

    const resolved = await resolveActiveSessionUser(req, {
      touchActivity: true,
    });
    if (!resolved) {
      clearSessionCookie(req, res);
      res.status(401).json({
        ok: false,
        error: 'Sesi Anda telah berakhir. Silakan login kembali.',
      });
      return;
    }

    const {
      targetUserId,
      currentPassword,
      newPassword,
      confirmPassword,
    } = (req.body || {}) as {
      targetUserId?: number;
      currentPassword?: string;
      newPassword?: string;
      confirmPassword?: string;
    };

    const desiredTargetId =
      targetUserId !== undefined && targetUserId !== null
        ? Number(targetUserId)
        : resolved.user.id;

    const isSelfChange = desiredTargetId === resolved.user.id;

    // Non-admin users can ONLY change their own password
    if (!isSelfChange && resolved.user.role !== 'ADMIN') {
      res.status(403).json({
        ok: false,
        error: 'Forbidden: Anda hanya dapat mengubah password akun Anda sendiri.',
      });
      return;
    }

    const cleanNew = String(newPassword || '');
    const cleanConfirm =
      confirmPassword !== undefined ? String(confirmPassword) : cleanNew;

    if (cleanNew.length < 6) {
      res.status(400).json({
        ok: false,
        error: 'Password baru minimal harus terdiri dari 6 karakter.',
      });
      return;
    }

    if (cleanNew !== cleanConfirm) {
      res.status(400).json({
        ok: false,
        error: 'Konfirmasi password baru tidak cocok.',
      });
      return;
    }

    const users = bootstrapAndHashUsers(resolved.state.users);
    const targetUser = users.find((u) => u.id === desiredTargetId);
    if (!targetUser) {
      res.status(404).json({
        ok: false,
        error: 'Akun user tidak ditemukan.',
      });
      return;
    }

    // Verify current password when user is changing their own password (unless Admin explicitly resets another user)
    if (isSelfChange) {
      const cleanCurrent = String(currentPassword || '');
      if (!cleanCurrent) {
        res.status(400).json({
          ok: false,
          error: 'Password saat ini wajib diisi.',
        });
        return;
      }
      if (!timingSafePasswordEqual(cleanCurrent, targetUser.password)) {
        res.status(401).json({
          ok: false,
          error: 'Password saat ini yang Anda masukkan salah.',
        });
        return;
      }
      if (timingSafePasswordEqual(cleanNew, targetUser.password)) {
        res.status(400).json({
          ok: false,
          error: 'Password baru tidak boleh sama dengan password lama.',
        });
        return;
      }
    }

    const hashedNewPassword = hashPasswordScrypt(cleanNew);
    const updatedUser: AppUserRecord = {
      ...targetUser,
      password: hashedNewPassword,
    };

    const nextState: SmartOltDatabaseState = {
      ...resolved.state,
      users: users.map((u) => (u.id === targetUser.id ? updatedUser : u)),
    };
    await saveDatabaseState(nextState);

    res.json({
      ok: true,
      message: isSelfChange
        ? 'Password akun Anda berhasil diperbarui.'
        : `Password untuk user "${targetUser.username}" berhasil diperbarui.`,
      user: sanitizeUserForClient(updatedUser),
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: (err as Error).message });
  }
});

interface AppBrandingRecord {
  brand_name: string;
  brand_logo: string;
  page_title: string;
  updated_at: string;
}

const DEFAULT_APP_BRANDING: AppBrandingRecord = {
  brand_name: 'JETCYBERNET',
  brand_logo: '',
  page_title: '',
  updated_at: '',
};

function sanitizeAppBrandingInput(input: {
  brand_name?: unknown;
  brand_logo?: unknown;
  page_title?: unknown;
}): { ok: true; data: AppBrandingRecord } | { ok: false; error: string } {
  const rawName = typeof input.brand_name === 'string' ? input.brand_name.trim() : '';
  const rawLogo = typeof input.brand_logo === 'string' ? input.brand_logo.trim() : '';
  const rawTitle = typeof input.page_title === 'string' ? input.page_title.trim() : '';

  const brand_name = (rawName || DEFAULT_APP_BRANDING.brand_name).slice(0, 80);
  const page_title = rawTitle.slice(0, 160);

  if (rawLogo) {
    const isDataImage = /^data:image\/[a-zA-Z0-9.+-]+;base64,/i.test(rawLogo) || /^data:image\/svg\+xml/i.test(rawLogo);
    const isHttpUrl = /^https?:\/\//i.test(rawLogo) || rawLogo.startsWith('/');
    if (!isDataImage && !isHttpUrl) {
      return {
        ok: false,
        error: 'Format logo tidak valid. Gunakan upload gambar atau URL http(s)://.',
      };
    }
    if (rawLogo.length > 2 * 1024 * 1024) {
      return {
        ok: false,
        error: 'Ukuran gambar logo terlalu besar (maksimal 2MB).',
      };
    }
  }

  return {
    ok: true,
    data: {
      brand_name,
      brand_logo: rawLogo,
      page_title,
      updated_at: new Date().toISOString(),
    },
  };
}

async function loadAppBranding(): Promise<AppBrandingRecord> {
  if (pgPool && pgConnected) {
    try {
      const res = await pgPool.query(
        'SELECT brand_name, brand_logo, page_title, updated_at FROM app_branding WHERE id = 1'
      );
      if (res.rows && res.rows.length > 0) {
        const r = res.rows[0];
        const branding: AppBrandingRecord = {
          brand_name: String(r.brand_name || DEFAULT_APP_BRANDING.brand_name),
          brand_logo: String(r.brand_logo || ''),
          page_title: String(r.page_title || ''),
          updated_at: r.updated_at ? new Date(r.updated_at).toISOString() : '',
        };
        try {
          sqliteDb
            .prepare(
              `INSERT INTO app_branding (id, brand_name, brand_logo, page_title, updated_at)
               VALUES (1, ?, ?, ?, ?)
               ON CONFLICT(id) DO UPDATE SET
                 brand_name = excluded.brand_name,
                 brand_logo = excluded.brand_logo,
                 page_title = excluded.page_title,
                 updated_at = excluded.updated_at`
            )
            .run(branding.brand_name, branding.brand_logo, branding.page_title, branding.updated_at);
        } catch {
          // Ignore SQLite mirror error
        }
        return branding;
      }
    } catch {
      // Fallback to SQLite below
    }
  }

  try {
    const row = sqliteDb
      .prepare('SELECT brand_name, brand_logo, page_title, updated_at FROM app_branding WHERE id = 1')
      .get() as Partial<AppBrandingRecord> | undefined;
    if (row) {
      return {
        brand_name: String(row.brand_name || DEFAULT_APP_BRANDING.brand_name),
        brand_logo: String(row.brand_logo || ''),
        page_title: String(row.page_title || ''),
        updated_at: String(row.updated_at || ''),
      };
    }
  } catch {
    // Fallback to default
  }

  return { ...DEFAULT_APP_BRANDING };
}

async function saveAppBranding(branding: AppBrandingRecord): Promise<AppBrandingRecord> {
  sqliteDb
    .prepare(
      `INSERT INTO app_branding (id, brand_name, brand_logo, page_title, updated_at)
       VALUES (1, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         brand_name = excluded.brand_name,
         brand_logo = excluded.brand_logo,
         page_title = excluded.page_title,
         updated_at = excluded.updated_at`
    )
    .run(branding.brand_name, branding.brand_logo, branding.page_title, branding.updated_at);

  if (pgPool && pgConnected) {
    try {
      await pgPool.query(
        `INSERT INTO app_branding (id, brand_name, brand_logo, page_title, updated_at)
         VALUES (1, $1, $2, $3, $4)
         ON CONFLICT (id) DO UPDATE SET
           brand_name = EXCLUDED.brand_name,
           brand_logo = EXCLUDED.brand_logo,
           page_title = EXCLUDED.page_title,
           updated_at = EXCLUDED.updated_at`,
        [branding.brand_name, branding.brand_logo, branding.page_title, branding.updated_at]
      );
    } catch (pgErr) {
      console.error('[Branding] Failed saving to PostgreSQL (SQLite updated):', formatPgError(pgErr));
    }
  }

  return branding;
}

// Global API Authentication Guard Middleware:
// Every /api/* endpoint below requires a valid cryptographic session token!
app.use('/api', async (req, res, next) => {
  if (
    req.path === '/auth/login' ||
    req.path === '/auth/session' ||
    req.path === '/auth/logout' ||
    req.path === '/auth/keepalive' ||
    req.path === '/auth/switch-user' ||
    req.path === '/auth/change-password' ||
    (req.path === '/branding' && req.method === 'GET')
  ) {
    next();
    return;
  }

  try {
    const isBackgroundPoll =
      String(req.headers['x-background-poll'] || '') === '1';
    const resolved = await resolveActiveSessionUser(req, {
      touchActivity: !isBackgroundPoll,
    });
    if (!resolved) {
      clearSessionCookie(req, res);
      res.status(401).json({
        ok: false,
        authenticated: false,
        error: 'Unauthorized: Sesi login wajib aktif untuk mengakses API.',
      });
      return;
    }
    // CSRF safeguard for cookie-authenticated state-changing requests
    const isMutatingMethod =
      req.method === 'POST' ||
      req.method === 'PUT' ||
      req.method === 'PATCH' ||
      req.method === 'DELETE';
    const hasBearerHeader = Boolean(
      req.headers.authorization &&
        req.headers.authorization.toLowerCase().startsWith('bearer ')
    );
    if (isMutatingMethod && !hasBearerHeader) {
      const hasCustomHeader = Boolean(req.headers['x-requested-with']);
      const origin = String(req.headers.origin || '');
      const expectedHost = String(
        req.headers['x-forwarded-host'] || req.headers.host || ''
      ).toLowerCase();
      let originMatchesHost = false;
      if (origin && expectedHost) {
        try {
          originMatchesHost = new URL(origin).host.toLowerCase() === expectedHost;
        } catch {
          originMatchesHost = false;
        }
      }
      if (!hasCustomHeader && !originMatchesHost) {
        res.status(403).json({
          ok: false,
          error: 'Forbidden: Cross-origin request ditolak.',
        });
        return;
      }
    }

    (req as AuthedRequest).authUser = resolved.user;
    (req as AuthedRequest).authSession = resolved.sessionRow;
    next();
  } catch (err) {
    res.status(500).json({ ok: false, error: (err as Error).message });
  }
});

// GET /api/branding — Public live branding (logo, brand name, browser tab title) from database
app.get('/api/branding', async (_req, res) => {
  try {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
    const branding = await loadAppBranding();
    res.json({ ok: true, branding });
  } catch (err) {
    res.status(500).json({ ok: false, error: (err as Error).message });
  }
});

// POST /api/branding — Save branding (logo, brand name, browser tab title) live to database
app.post(
  '/api/branding',
  requireRoles('ADMIN', 'OPERATOR', 'TECHNICIAN'),
  async (req, res) => {
    try {
      const sanitized = sanitizeAppBrandingInput(req.body || {});
      if (!sanitized.ok) {
        res.status(400).json({ ok: false, error: sanitized.error });
        return;
      }
      const saved = await saveAppBranding(sanitized.data);
      res.json({ ok: true, branding: saved });
    } catch (err) {
      res.status(500).json({ ok: false, error: (err as Error).message });
    }
  }
);

// GET /api/state — Load live database state + PostgreSQL connection status
app.get('/api/state', async (req, res) => {
  try {
    const authUser = (req as AuthedRequest).authUser;
    const state = await loadDatabaseState();
    // Auto-repair any ONU whose pppoe_username or pppoe_password was polluted by OLT Telnet login banner
    let repaired = false;
    state.onus = state.onus.map((u) => {
      const badUser =
        u.pppoe_username &&
        (u.pppoe_username.trim().toLowerCase() === 'zte' ||
          u.pppoe_username.includes('%'));
      const badPass =
        u.pppoe_password &&
        (u.pppoe_password.includes('%') ||
          u.pppoe_password.toLowerCase().includes('not strong'));
      if (!badUser && !badPass) return u;
      repaired = true;
      return {
        ...u,
        pppoe_username: badUser
          ? (u.customer_name || u.serial_number).toLowerCase()
          : u.pppoe_username,
        pppoe_password: badPass ? 'jetcyber' : u.pppoe_password,
      };
    });
    if (repaired) {
      await saveDatabaseState(state);
    }

    const sanitized = sanitizeStateForClient(state, authUser?.role, authUser?.id);

    const isAdminUser = authUser?.role === 'ADMIN';
    res.json({
      state: sanitized,
      meta: isAdminUser
        ? {
            dbEngine: activeDbEngine,
            pgConnected,
            pgConfig: {
              host: currentPgConfig.host,
              port: currentPgConfig.port,
              user: currentPgConfig.user,
              database: currentPgConfig.database,
            },
            pgLastError,
            dockerPort: Number(process.env.PORT) || 3004,
          }
        : {
            dbEngine: pgConnected ? 'PostgreSQL' : 'SQLite',
            pgConnected,
          },
    });
  } catch (err) {
    res.status(500).json({ error: (err as Error).message });
  }
});

// POST /api/db/config — Admin-only test & update PostgreSQL connection
app.post('/api/db/config', requireRoles('ADMIN'), async (req, res) => {
  try {
    if (!checkApiRateLimit(req, 'db-config', 10, 60_000)) {
      res.status(429).json({ ok: false, error: 'Terlalu banyak permintaan konfigurasi DB. Tunggu 1 menit.' });
      return;
    }
    const { host, port, user, password, database } = req.body || {};
    const targetHost = String(host || currentPgConfig.host || 'localhost').trim();
    const targetPort = Number(port || currentPgConfig.port || 5435);
    if (isBlockedSsrfHost(targetHost, { allowLoopback: true }) || !isValidTcpPort(targetPort)) {
      res.status(400).json({ ok: false, error: 'Host atau port PostgreSQL tidak valid.' });
      return;
    }

    const nextCfg: PgConnectionConfig = {
      host: targetHost,
      port: targetPort,
      user: String(user || currentPgConfig.user || 'likhin').trim(),
      password:
        password && password !== MASKED_SECRET
          ? String(password)
          : currentPgConfig.password,
      database: String(database || currentPgConfig.database || 'smartolt_db').trim(),
    };

    const result = await initPostgresConnection(nextCfg);
    const state = await loadDatabaseState();
    if (result.connected) {
      await saveDatabaseState(state);
    }

    res.json({
      ok: result.connected,
      error: result.error || null,
      meta: {
        dbEngine: activeDbEngine,
        pgConnected,
        pgConfig: {
          host: currentPgConfig.host,
          port: currentPgConfig.port,
          user: currentPgConfig.user,
          database: currentPgConfig.database,
        },
        pgLastError,
        dockerPort: Number(process.env.PORT) || 3004,
      },
    });
  } catch (err) {
    res.status(500).json({ error: (err as Error).message });
  }
});

// POST /api/state/sync — Persist updated state to PostgreSQL (and SQLite cache)
// Includes RBAC, secret preservation, scrypt hashing, and non-destructive ONU merge protection
app.post(
  '/api/state/sync',
  requireRoles('ADMIN', 'OPERATOR', 'TECHNICIAN'),
  async (req, res) => {
    try {
      const authUser = (req as AuthedRequest).authUser;
      const nextState = req.body.state as SmartOltDatabaseState;
      const allowShrink = Boolean(req.body.allowShrink);
      if (!nextState || !Array.isArray(nextState.olts)) {
        res.status(400).json({ error: 'Invalid database state payload' });
        return;
      }

      const currentDbState = await loadDatabaseState();
      const existingUsers = bootstrapAndHashUsers(currentDbState.users);

      // Always preserve masked/blank OLT secrets against existing DB record and reset Telnet lockout backoff when connection credentials change
      nextState.olts = (nextState.olts || []).map((o) => {
        const prevOlt = currentDbState.olts.find((eo) => eo.id === o.id);
        if (!prevOlt) return o;
        const resolvedOlt = {
          ...o,
          olt_password:
            !o.olt_password || o.olt_password === MASKED_SECRET
              ? prevOlt.olt_password
              : o.olt_password,
          enable_password:
            !o.enable_password || o.enable_password === MASKED_SECRET
              ? prevOlt.enable_password
              : o.enable_password,
          snmp_read_community:
            !o.snmp_read_community || o.snmp_read_community === MASKED_SECRET
              ? prevOlt.snmp_read_community
              : o.snmp_read_community,
          snmp_write_community:
            !o.snmp_write_community || o.snmp_write_community === MASKED_SECRET
              ? prevOlt.snmp_write_community
              : o.snmp_write_community,
        };
        if (
          prevOlt.ip_address !== resolvedOlt.ip_address ||
          prevOlt.telnet_port !== resolvedOlt.telnet_port ||
          prevOlt.olt_username !== resolvedOlt.olt_username ||
          prevOlt.olt_password !== resolvedOlt.olt_password
        ) {
          clearTelnetAuthBackoff(prevOlt.ip_address, prevOlt.telnet_port);
          clearTelnetAuthBackoff(resolvedOlt.ip_address, resolvedOlt.telnet_port);
          void closePooledTelnetSession(prevOlt.ip_address, prevOlt.telnet_port);
        }
        return resolvedOlt;
      });

      // Security enforcement: Only ADMIN can modify user accounts or TR-069 ACS secrets
      if (authUser?.role !== 'ADMIN') {
        nextState.users = existingUsers;
        nextState.tr069_profiles = currentDbState.tr069_profiles;
      } else if (Array.isArray(nextState.users) && nextState.users.length > 0) {
        const currentSessionTokenHash = (req as AuthedRequest).authSession?.token_hash || '';
        nextState.users = nextState.users.map((u) => {
          const prev = existingUsers.find((eu) => eu.id === u.id);
          // Prevent Admin from accidentally deactivating their own currently active account
          const safeIsActive =
            prev && authUser && prev.id === authUser.id ? true : Boolean(u.is_active);
          const rawIncomingPwd = typeof u.password === 'string' ? u.password : '';
          const trimmedPwd = rawIncomingPwd.trim();
          const isMaskedOrEmpty =
            !trimmedPwd ||
            rawIncomingPwd === MASKED_SECRET ||
            trimmedPwd === MASKED_SECRET ||
            /^[•*]+$/.test(trimmedPwd) ||
            rawIncomingPwd.includes('•');

          if (prev && isMaskedOrEmpty) {
            return { ...u, is_active: safeIsActive, password: prev.password };
          }
          // If incoming plaintext already equals the existing hashed password, keep existing hash without revoking sessions
          if (
            prev &&
            !isScryptHash(rawIncomingPwd) &&
            timingSafePasswordEqual(rawIncomingPwd, prev.password)
          ) {
            return { ...u, is_active: safeIsActive, password: prev.password };
          }
          const finalPwd = isScryptHash(rawIncomingPwd)
            ? rawIncomingPwd
            : hashPasswordScrypt(rawIncomingPwd || crypto.randomBytes(12).toString('hex'));
          // Cabut sesi aktif user jika password benar-benar diubah (pertahankan sesi Admin saat ini jika mengubah password sendiri)
          if (prev && prev.password !== finalPwd) {
            if (authUser && prev.id === authUser.id && currentSessionTokenHash) {
              sqliteDb
                .prepare(`DELETE FROM auth_sessions WHERE user_id = ? AND token_hash != ?`)
                .run(prev.id, currentSessionTokenHash);
            } else {
              sqliteDb
                .prepare(`DELETE FROM auth_sessions WHERE user_id = ?`)
                .run(prev.id);
            }
          }
          return { ...u, is_active: safeIsActive, password: finalPwd };
        });

        // Immediately revoke active sessions for any user that was deleted or deactivated
        const activeUserIds = new Set(
          nextState.users.filter((u) => u.is_active).map((u) => u.id)
        );
        for (const prevUser of existingUsers) {
          if (!activeUserIds.has(prevUser.id)) {
            sqliteDb
              .prepare(`DELETE FROM auth_sessions WHERE user_id = ?`)
              .run(prevUser.id);
          }
        }
      } else {
        nextState.users = existingUsers;
      }

      // Always preserve the server's real-time OLT ONLINE/OFFLINE status across client state syncs
      if (Array.isArray(nextState.olts) && Array.isArray(currentDbState.olts)) {
        nextState.olts = nextState.olts.map((o) => {
          const prevOlt = currentDbState.olts.find((eo) => eo.id === o.id);
          if (!prevOlt) return o;
          return {
            ...o,
            status: prevOlt.status || o.status,
          };
        });
        const offlineIds = new Set(
          nextState.olts.filter((o) => o.status === 'OFFLINE').map((o) => o.id)
        );
        if (offlineIds.size > 0 && Array.isArray(nextState.onus)) {
          nextState.onus = nextState.onus.map((u) =>
            u.is_authorized && offlineIds.has(u.olt_id)
              ? {
                  ...u,
                  phase_state: 'OffLine' as const,
                  onu_rx_dbm: null,
                  olt_rx_dbm: null,
                  last_offline_reason: 'OLT Offline',
                }
              : u
          );
        }
      }

      // Protect OLTs, Zones, Sectors, ODPs, and ONUs from accidental overwrite by a stale frontend state
      const isExplicitUserMutation = Boolean(req.body.userMutation);
      if (!allowShrink && !isExplicitUserMutation) {
        if (nextState.olts.length === 0 && currentDbState.olts.length > 0) {
          nextState.olts = currentDbState.olts;
          nextState.olt_cards = mergeCollectionById(
            nextState.olt_cards,
            currentDbState.olt_cards
          );
          nextState.pon_ports = mergeCollectionById(
            nextState.pon_ports,
            currentDbState.pon_ports
          );
          nextState.uplink_ports = mergeCollectionById(
            nextState.uplink_ports,
            currentDbState.uplink_ports
          );
          nextState.vlans = mergeCollectionById(nextState.vlans, currentDbState.vlans);
          nextState.tr069_profiles = mergeCollectionById(
            nextState.tr069_profiles,
            currentDbState.tr069_profiles
          );
        }
        nextState.zones = mergeCollectionById(nextState.zones, currentDbState.zones);
        nextState.sectors = mergeCollectionById(
          nextState.sectors,
          currentDbState.sectors
        );
        nextState.odbs = mergeCollectionById(nextState.odbs, currentDbState.odbs);
        nextState.auto_provisioning_tasks = mergeCollectionById(
          nextState.auto_provisioning_tasks,
          currentDbState.auto_provisioning_tasks
        );
        nextState.auto_provisioning_history = mergeCollectionById(
          nextState.auto_provisioning_history,
          currentDbState.auto_provisioning_history
        );
        nextState.task_audit_logs = mergeCollectionById(
          nextState.task_audit_logs,
          currentDbState.task_audit_logs
        );
      }

      if (!allowShrink) {
        const activeOltIds = new Set(nextState.olts.map((o) => o.id));
        const clientOnus = Array.isArray(nextState.onus) ? nextState.onus : [];

        // Upgrade any placeholder `ONU-` SN/Name in clientOnus if currentDbState already has the real SN/Name
        const dbOnuByCoord = new Map<string, OnuRecord>();
        for (const dbOnu of currentDbState.onus) {
          if (dbOnu.onu_index !== null) {
            dbOnuByCoord.set(
              `${dbOnu.olt_id}:${dbOnu.board}:${dbOnu.port}:${dbOnu.onu_index}`,
              dbOnu
            );
          }
        }

        const upgradedClientOnus = clientOnus.map((co) => {
          if (co.onu_index === null) return co;
          const dbMatch = dbOnuByCoord.get(
            `${co.olt_id}:${co.board}:${co.port}:${co.onu_index}`
          );
          if (!dbMatch) return co;
          return {
            ...co,
            serial_number:
              co.serial_number.startsWith('ONU-') &&
              !dbMatch.serial_number.startsWith('ONU-')
                ? dbMatch.serial_number
                : co.serial_number,
            customer_name:
              (!co.customer_name || co.customer_name.startsWith('ONU-')) &&
              dbMatch.customer_name &&
              !dbMatch.customer_name.startsWith('ONU-')
                ? dbMatch.customer_name
                : co.customer_name,
            zone_id: isExplicitUserMutation
              ? co.zone_id
              : co.zone_id ?? dbMatch.zone_id ?? null,
            sector_id: isExplicitUserMutation
              ? co.sector_id
              : co.sector_id ?? dbMatch.sector_id ?? null,
            odb_id: isExplicitUserMutation
              ? co.odb_id
              : co.odb_id ?? dbMatch.odb_id ?? null,
            odb_port: isExplicitUserMutation
              ? co.odb_port
              : co.odb_port ?? dbMatch.odb_port ?? null,
          };
        });

        const clientIds = new Set(upgradedClientOnus.map((u) => u.id));
        const clientCoords = new Set(
          upgradedClientOnus
            .filter((u) => u.onu_index !== null)
            .map((u) => `${u.olt_id}:${u.board}:${u.port}:${u.onu_index}`)
        );
        const clientSns = new Set(
          upgradedClientOnus.map((u) => u.serial_number.toUpperCase())
        );

        for (const dbOnu of currentDbState.onus) {
          if (!activeOltIds.has(dbOnu.olt_id)) continue;
          const coordKey =
            dbOnu.onu_index !== null
              ? `${dbOnu.olt_id}:${dbOnu.board}:${dbOnu.port}:${dbOnu.onu_index}`
              : null;
          const snKey = dbOnu.serial_number.toUpperCase();
          if (
            !clientIds.has(dbOnu.id) &&
            (!coordKey || !clientCoords.has(coordKey)) &&
            !clientSns.has(snKey)
          ) {
            upgradedClientOnus.push(dbOnu);
            clientIds.add(dbOnu.id);
            if (coordKey) clientCoords.add(coordKey);
            clientSns.add(snKey);
          }
        }
        nextState.onus = upgradedClientOnus;
      }

      await saveDatabaseState(nextState);
      res.json({
        ok: true,
        dbEngine: activeDbEngine,
        pgConnected,
        state: sanitizeStateForClient(nextState, authUser?.role, authUser?.id),
      });
    } catch (err) {
      res.status(500).json({ error: (err as Error).message });
    }
  }
);

// POST /api/database/reset — Admin-only wipe all tables to 100% clean state
app.post('/api/database/reset', requireRoles('ADMIN'), async (req, res) => {
  try {
    if (!checkApiRateLimit(req, 'db-reset', 5, 60_000)) {
      res.status(429).json({ ok: false, error: 'Rate limit exceeded for database reset.' });
      return;
    }
    const cleanBoot: SmartOltDatabaseState = {
      ...INITIAL_DB_STATE,
      users: bootstrapAndHashUsers(INITIAL_DB_STATE.users),
    };
    await saveDatabaseState(cleanBoot);
    res.json({ ok: true, state: sanitizeStateForClient(cleanBoot, 'ADMIN') });
  } catch (err) {
    res.status(500).json({ error: (err as Error).message });
  }
});

// ============================================================================
// BACKUP & RESTORE ENGINE (/api/backup/*)
// ============================================================================
interface BackupSnapshotRow {
  id: number;
  label: string;
  created_by: string;
  created_at_wib: string;
  created_at_ms: number;
  olts_count: number;
  onus_count: number;
  zones_count: number;
  rks_count: number;
  users_count: number;
  size_bytes: number;
  json_payload?: string;
}

function getBackupSnapshotsMetaList(): Omit<BackupSnapshotRow, 'json_payload'>[] {
  return sqliteDb
    .prepare(
      `SELECT id, label, created_by, created_at_wib, created_at_ms,
              olts_count, onus_count, zones_count, rks_count, users_count, size_bytes
       FROM backup_snapshots
       ORDER BY created_at_ms DESC
       LIMIT 50`
    )
    .all() as Omit<BackupSnapshotRow, 'json_payload'>[];
}

function insertBackupSnapshot(
  state: SmartOltDatabaseState,
  label: string,
  createdBy: string
): Omit<BackupSnapshotRow, 'json_payload'> {
  const nowMs = Date.now();
  const jkt = new Date(nowMs + 7 * 3600 * 1000);
  const nowWib = `${jkt.getUTCFullYear()}-${String(
    jkt.getUTCMonth() + 1
  ).padStart(2, '0')}-${String(jkt.getUTCDate()).padStart(2, '0')} ${String(
    jkt.getUTCHours()
  ).padStart(2, '0')}:${String(jkt.getUTCMinutes()).padStart(2, '0')}:${String(
    jkt.getUTCSeconds()
  ).padStart(2, '0')} WIB`;

  const payloadStr = JSON.stringify(state);
  const sizeBytes = Buffer.byteLength(payloadStr, 'utf8');
  const oltsCount = Array.isArray(state.olts) ? state.olts.length : 0;
  const onusCount = Array.isArray(state.onus) ? state.onus.length : 0;
  const zonesCount = Array.isArray(state.zones) ? state.zones.length : 0;
  const rksCount =
    (Array.isArray(state.sectors) ? state.sectors.length : 0) +
    (Array.isArray(state.odbs) ? state.odbs.length : 0);
  const usersCount = Array.isArray(state.users)
    ? state.users.length
    : DEFAULT_APP_USERS.length;

  const info = sqliteDb
    .prepare(
      `INSERT INTO backup_snapshots (
        label, created_by, created_at_wib, created_at_ms,
        olts_count, onus_count, zones_count, rks_count, users_count, size_bytes, json_payload
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .run(
      label,
      createdBy,
      nowWib,
      nowMs,
      oltsCount,
      onusCount,
      zonesCount,
      rksCount,
      usersCount,
      sizeBytes,
      payloadStr
    );

  return {
    id: Number(info.lastInsertRowid),
    label,
    created_by: createdBy,
    created_at_wib: nowWib,
    created_at_ms: nowMs,
    olts_count: oltsCount,
    onus_count: onusCount,
    zones_count: zonesCount,
    rks_count: rksCount,
    users_count: usersCount,
    size_bytes: sizeBytes,
  };
}

// GET /api/backup/snapshots — Admin-only list server backup snapshots
app.get('/api/backup/snapshots', requireRoles('ADMIN'), async (_req, res) => {
  try {
    let snapshots = getBackupSnapshotsMetaList();
    if (snapshots.length === 0) {
      const currentState = await loadDatabaseState();
      insertBackupSnapshot(
        currentState,
        'Initial System Snapshot (Auto)',
        'system'
      );
      snapshots = getBackupSnapshotsMetaList();
    }
    res.json({ ok: true, snapshots });
  } catch (err) {
    res.status(500).json({ ok: false, error: (err as Error).message });
  }
});

// POST /api/backup/snapshots — Admin-only create a new server backup snapshot
app.post('/api/backup/snapshots', requireRoles('ADMIN'), async (req, res) => {
  try {
    if (!checkApiRateLimit(req, 'backup-create', 15, 60_000)) {
      res.status(429).json({ ok: false, error: 'Rate limit snapshot backup tercapai.' });
      return;
    }
    const authUser = (req as AuthedRequest).authUser;
    const { label } = (req.body || {}) as { label?: string };
    const state = await loadDatabaseState();
    const cleanLabel =
      String(label || '').trim().slice(0, 120) || 'Manual Backup Snapshot';
    const created = insertBackupSnapshot(
      state,
      cleanLabel,
      authUser?.username || 'admin'
    );
    const snapshots = getBackupSnapshotsMetaList();
    res.json({ ok: true, created, snapshots });
  } catch (err) {
    res.status(500).json({ ok: false, error: (err as Error).message });
  }
});

// GET /api/backup/snapshots/:id/download — Admin-only download full JSON (with user password hashes masked)
app.get('/api/backup/snapshots/:id/download', requireRoles('ADMIN'), (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      res.status(400).json({ ok: false, error: 'Snapshot ID tidak valid.' });
      return;
    }
    const row = sqliteDb
      .prepare(`SELECT * FROM backup_snapshots WHERE id = ?`)
      .get(id) as BackupSnapshotRow | undefined;
    if (!row || !row.json_payload) {
      res.status(404).json({ ok: false, error: 'Snapshot tidak ditemukan.' });
      return;
    }
    const rawState = JSON.parse(row.json_payload) as SmartOltDatabaseState;
    const safeBackupState = sanitizeStateForClient(rawState, 'ADMIN');
    res.json({
      ok: true,
      backup: {
        app: 'JETCYBERNET-SMARTOLT',
        version: '2.4',
        snapshotId: row.id,
        label: row.label,
        createdBy: row.created_by,
        exportedAtWib: row.created_at_wib,
        state: safeBackupState,
      },
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: (err as Error).message });
  }
});

// DELETE /api/backup/snapshots/:id — Admin-only delete a server backup snapshot
app.delete('/api/backup/snapshots/:id', requireRoles('ADMIN'), (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) {
      res.status(400).json({ ok: false, error: 'Snapshot ID tidak valid.' });
      return;
    }
    sqliteDb.prepare(`DELETE FROM backup_snapshots WHERE id = ?`).run(id);
    const snapshots = getBackupSnapshotsMetaList();
    res.json({ ok: true, snapshots });
  } catch (err) {
    res.status(500).json({ ok: false, error: (err as Error).message });
  }
});

// POST /api/backup/restore — Admin-only restore database from uploaded backup JSON or server snapshot
app.post('/api/backup/restore', requireRoles('ADMIN'), async (req, res) => {
  try {
    const authUser = (req as AuthedRequest).authUser!;
    if (!checkApiRateLimit(req, 'backup-restore', 10, 60_000)) {
      res.status(429).json({ ok: false, error: 'Rate limit restore tercapai. Tunggu 1 menit.' });
      return;
    }

    const { snapshotId, state: uploadedState, mode = 'OVERWRITE' } = (req.body ||
      {}) as {
      snapshotId?: number;
      state?: SmartOltDatabaseState;
      mode?: 'OVERWRITE' | 'MERGE';
    };

    const currentState = await loadDatabaseState();
    let incomingState: SmartOltDatabaseState | null = null;

    if (snapshotId !== undefined && snapshotId !== null) {
      const parsedSnapId = Number(snapshotId);
      if (!Number.isInteger(parsedSnapId) || parsedSnapId <= 0) {
        res.status(400).json({ ok: false, error: 'Snapshot ID tidak valid.' });
        return;
      }
      const row = sqliteDb
        .prepare(`SELECT * FROM backup_snapshots WHERE id = ?`)
        .get(parsedSnapId) as BackupSnapshotRow | undefined;
      if (!row || !row.json_payload) {
        res.status(404).json({ ok: false, error: 'Snapshot tidak ditemukan.' });
        return;
      }
      incomingState = JSON.parse(row.json_payload) as SmartOltDatabaseState;
    } else if (uploadedState && Array.isArray(uploadedState.olts)) {
      incomingState = uploadedState;
    }

    if (!incomingState || !Array.isArray(incomingState.olts)) {
      res.status(400).json({
        ok: false,
        error: 'Format data backup tidak valid (tabel OLT tidak ditemukan).',
      });
      return;
    }

    // Create automatic safety snapshot before restoring
    insertBackupSnapshot(
      currentState,
      `Auto-Backup sebelum Restore (${mode})`,
      authUser.username
    );

    const mergeById = <T extends { id: number }>(
      existing: T[] = [],
      incoming: T[] = []
    ): T[] => {
      const map = new Map<number, T>();
      for (const item of existing) map.set(item.id, item);
      for (const item of incoming) map.set(item.id, item);
      return Array.from(map.values());
    };

    const existingUsers = bootstrapAndHashUsers(currentState.users);

    let restoredUsers: AppUserRecord[] = existingUsers;
    if (Array.isArray(incomingState.users) && incomingState.users.length > 0) {
      const sanitizedIncomingUsers = incomingState.users.map((u) => {
        const prev = existingUsers.find((eu) => eu.id === u.id);
        if (prev && (!u.password || u.password === MASKED_SECRET)) {
          return { ...u, password: prev.password };
        }
        return u;
      });
      restoredUsers =
        mode === 'MERGE'
          ? mergeById(existingUsers, sanitizedIncomingUsers)
          : sanitizedIncomingUsers;
    }

    // Pastikan seluruh password hasil restore ter-hash scrypt & akun admin aktif tetap terjaga
    restoredUsers = bootstrapAndHashUsers(restoredUsers);
    if (!restoredUsers.some((u) => u.id === authUser.id && u.is_active)) {
      restoredUsers = [
        ...restoredUsers.filter((u) => u.id !== authUser.id),
        { ...authUser, is_active: true },
      ];
    }

    const finalState: SmartOltDatabaseState =
      mode === 'MERGE'
        ? {
            ...currentState,
            olts: mergeById(currentState.olts, incomingState.olts),
            olt_cards: mergeById(
              currentState.olt_cards,
              incomingState.olt_cards || []
            ),
            pon_ports: mergeById(
              currentState.pon_ports,
              incomingState.pon_ports || []
            ),
            uplink_ports: mergeById(
              currentState.uplink_ports,
              incomingState.uplink_ports || []
            ),
            vlans: mergeById(currentState.vlans, incomingState.vlans || []),
            zones: mergeById(currentState.zones, incomingState.zones || []),
            sectors: mergeById(
              currentState.sectors || [],
              incomingState.sectors || []
            ),
            odbs: mergeById(currentState.odbs, incomingState.odbs || []),
            speed_profiles: mergeById(
              currentState.speed_profiles,
              incomingState.speed_profiles || []
            ),
            onus: mergeById(currentState.onus, incomingState.onus || []),
            users: restoredUsers,
            provisioning_logs: mergeById(
              currentState.provisioning_logs,
              incomingState.provisioning_logs || []
            ),
          }
        : {
            ...INITIAL_DB_STATE,
            ...incomingState,
            sectors: incomingState.sectors || [],
            users: restoredUsers,
          };

    await saveDatabaseState(finalState);
    // Cabut sesi user lain selain Admin yang sedang melakukan restore penuh
    if (mode === 'OVERWRITE') {
      sqliteDb
        .prepare(`DELETE FROM auth_sessions WHERE user_id != ?`)
        .run(authUser.id);
    }
    const snapshots = getBackupSnapshotsMetaList();

    res.json({
      ok: true,
      state: sanitizeStateForClient(finalState, 'ADMIN'),
      snapshots,
      summary: {
        olts: finalState.olts.length,
        onus: finalState.onus.length,
        zones: finalState.zones.length,
        sectors: (finalState.sectors || []).length,
        odbs: finalState.odbs.length,
        users: (finalState.users || []).length,
      },
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: (err as Error).message });
  }
});

// POST /api/telnet/test — Test TCP Telnet reachability to an OLT IP (dilengkapi proteksi SSRF)
app.post(
  '/api/telnet/test',
  requireRoles('ADMIN', 'OPERATOR', 'TECHNICIAN'),
  async (req, res) => {
    if (!checkApiRateLimit(req, 'telnet-test', 20, 60_000)) {
      res.status(429).json({ ok: false, error: 'Terlalu banyak pengujian Telnet. Coba lagi sebentar.' });
      return;
    }
    const { host, port, username, password } = req.body || {};
    const cleanHost = String(host || '').trim();
    const targetPort = Number(port || 23);
    if (!cleanHost || isBlockedSsrfHost(cleanHost, { allowLoopback: false })) {
      res.status(400).json({ ok: false, error: 'Host/IP OLT tidak valid atau diblokir oleh proteksi SSRF.' });
      return;
    }
    if (!isValidTcpPort(targetPort)) {
      res.status(400).json({ ok: false, error: 'Port Telnet harus antara 1 - 65535.' });
      return;
    }
    const cleanPass = password && password !== MASKED_SECRET ? password : '';
    const result = await executeTelnetSession({
      host: cleanHost,
      port: targetPort,
      username,
      password: cleanPass,
      commands: ['show version'],
      timeoutMs: 8000,
    });
    res.json(result);
  }
);

// Track active real-time poll locks per OLT so background polls never overlap
const oltPollInFlight = new Set<number>();
let roundRobinTelemetryCursor = 0;

/**
 * Helper to query live OLT `gpon-olt_1/<board>/<port>` and return all used ONU indices
 * and any existing index already bound to `serialNumber`.
 */
async function inspectLivePonPortIndices(params: {
  host: string;
  port: number;
  username?: string;
  password?: string;
  enablePassword?: string;
  boardNum: number;
  portNum: number;
  serialNumber?: string;
  dbUsedIndices?: number[];
}): Promise<{
  reachable: boolean;
  usedIndices: number[];
  existingSnIndex: number | null;
  nextFreeIndex: number;
  snByIndex: Map<number, string>;
}> {
  const ponIf = `gpon-olt_1/${params.boardNum}/${params.portNum}`;
  const telnetRes = await executeTelnetSession({
    host: params.host,
    port: params.port,
    username: params.username,
    password: params.password,
    enablePassword: params.enablePassword,
    commands: [
      `show gpon onu state ${ponIf}`,
      `show running-config interface ${ponIf}`,
    ],
    timeoutMs: 12000,
  });

  const usedSet = new Set<number>(params.dbUsedIndices || []);
  const snByIndex = new Map<number, string>();
  let existingSnIndex: number | null = null;
  const targetSn = (params.serialNumber || '').trim().toUpperCase();

  if (telnetRes.reachable && telnetRes.output) {
    // 1. Parse `onu <idx> type <type> sn <SN>` from `show running-config interface gpon-olt_1/B/P`
    const onuLineRegex = /onu\s+(\d+)\s+type\s+\S+\s+sn\s+([A-Za-z0-9]+)/gi;
    let m: RegExpExecArray | null;
    while ((m = onuLineRegex.exec(telnetRes.output)) !== null) {
      const idx = parseInt(m[1], 10);
      const sn = m[2].trim().toUpperCase();
      if (idx > 0 && idx <= 128) {
        usedSet.add(idx);
        snByIndex.set(idx, sn);
        if (targetSn && sn === targetSn) {
          existingSnIndex = idx;
        }
      }
    }

    // 2. Parse `1/B/P:<idx>` from `show gpon onu state gpon-olt_1/B/P`
    const parsedStates = parseZteOnuStateOutput(telnetRes.output);
    for (const st of parsedStates) {
      if (st.onuIndex > 0 && st.onuIndex <= 128) {
        usedSet.add(st.onuIndex);
      }
    }
  }

  const usedIndices = Array.from(usedSet).sort((a, b) => a - b);
  const nextFreeIndex =
    existingSnIndex !== null
      ? existingSnIndex
      : findNextAvailableOnuIndex(usedIndices, 128);

  return {
    reachable: telnetRes.reachable,
    usedIndices,
    existingSnIndex,
    nextFreeIndex,
    snByIndex,
  };
}

// POST /api/olts/:id/check-pon-indices — Live Telnet check of used ONU indices on a PON port
app.post(
  '/api/olts/:id/check-pon-indices',
  requireRoles('ADMIN', 'OPERATOR', 'TECHNICIAN'),
  async (req, res) => {
    try {
      const oltId = Number(req.params.id);
      if (!Number.isInteger(oltId) || oltId <= 0) {
        res.status(400).json({ ok: false, error: 'OLT ID tidak valid.' });
        return;
      }
      const { board = 3, port = 1, serialNumber = '' } = req.body || {};
      const state = await loadDatabaseState();
      const olt = state.olts.find((o) => o.id === oltId) || state.olts[0];
      if (!olt) {
        res.status(404).json({ ok: false, error: 'OLT not found' });
        return;
      }
      if (isBlockedSsrfHost(olt.ip_address, { allowLoopback: false }) || !isValidTcpPort(olt.telnet_port)) {
        res.status(400).json({ ok: false, error: 'Alamat OLT diblokir oleh proteksi SSRF.' });
        return;
      }

      const dbUsedIndices = state.onus
        .filter(
          (u) =>
            u.olt_id === olt.id &&
            u.is_authorized &&
            u.board === Number(board) &&
            u.port === Number(port) &&
            u.onu_index !== null &&
            u.serial_number.toUpperCase() !== String(serialNumber).toUpperCase()
        )
        .map((u) => u.onu_index as number);

      const check = await inspectLivePonPortIndices({
      host: olt.ip_address,
      port: olt.telnet_port,
      username: olt.olt_username,
      password: olt.olt_password,
      enablePassword: olt.enable_password,
      boardNum: Number(board),
      portNum: Number(port),
      serialNumber: String(serialNumber),
      dbUsedIndices,
    });

      res.json({
        ok: true,
        reachable: check.reachable,
        usedIndices: check.usedIndices,
        existingSnIndex: check.existingSnIndex,
        nextFreeIndex: check.nextFreeIndex,
      });
    } catch (err) {
      res.status(500).json({ ok: false, error: (err as Error).message });
    }
  }
);

// POST /api/telnet/exec — Execute live CLI commands on OLT via TCP Telnet
// Dilengkapi validasi SSRF, RBAC (VIEWER hanya boleh command `show`), dan collision guard!
app.post('/api/telnet/exec', async (req, res) => {
  const authUser = (req as AuthedRequest).authUser;
  if (!checkApiRateLimit(req, 'telnet-exec', 90, 60_000)) {
    res.status(429).json({ ok: false, error: 'Rate limit Telnet tercapai. Tunggu beberapa detik.' });
    return;
  }

  const {
    oltId,
    commands,
    ip_address,
    telnet_port,
    olt_username,
    olt_password,
    enable_password,
  } = (req.body || {}) as {
    oltId: number;
    commands: string[] | string;
    ip_address?: string;
    telnet_port?: number;
    olt_username?: string;
    olt_password?: string;
    enable_password?: string;
  };
  const state = await loadDatabaseState();
  const olt =
    state.olts.find((o) => o.id === Number(oltId)) || state.olts[0];

  const isViewerRole = authUser?.role === 'VIEWER';
  if (
    isViewerRole &&
    authUser &&
    !authUser.access_all_olts &&
    (!olt || !(authUser.allowed_olt_ids || []).includes(olt.id))
  ) {
    res.status(403).json({
      ok: false,
      error: 'Forbidden: Akun VIEWER Anda tidak memiliki hak akses ke perangkat OLT ini.',
    });
    return;
  }

  const targetHost = String(
    (!isViewerRole ? ip_address : undefined) || olt?.ip_address || ''
  ).trim();
  const targetPort = Number(
    (!isViewerRole ? telnet_port : undefined) || olt?.telnet_port || 23
  );
  const targetUser =
    (!isViewerRole ? olt_username : undefined) || olt?.olt_username || 'zte';
  const targetPass =
    (!isViewerRole && olt_password && olt_password !== MASKED_SECRET
      ? olt_password
      : '') ||
    olt?.olt_password ||
    '';
  const targetEnablePass =
    (!isViewerRole && enable_password && enable_password !== MASKED_SECRET
      ? enable_password
      : '') ||
    olt?.enable_password ||
    targetPass ||
    'zxr10';

  if (!targetHost) {
    res.status(404).json({ ok: false, error: 'OLT IP address not found in database' });
    return;
  }
  if (isBlockedSsrfHost(targetHost, { allowLoopback: false }) || !isValidTcpPort(targetPort)) {
    res.status(400).json({ ok: false, error: 'Host atau port OLT tidak valid / diblokir oleh proteksi SSRF.' });
    return;
  }

  let rawScript = Array.isArray(commands)
    ? commands.join('\n')
    : String(commands || '');
  const lineCount = rawScript.split(/\r?\n/).length;
  if (lineCount > 600) {
    res.status(400).json({ ok: false, error: 'Terlalu banyak baris perintah CLI dalam satu eksekusi (maks. 600).' });
    return;
  }

  // Role VIEWER hanya boleh menjalankan perintah read-only `show ...`
  if (isViewerRole) {
    const normalizedCheck = normalizeCliCommandsForExecution(rawScript);
    const hasMutatingCmd = normalizedCheck.some(
      (c) => !/^show\s+/i.test(c) && !/^terminal\s+/i.test(c)
    );
    if (hasMutatingCmd || normalizedCheck.length === 0) {
      res.status(403).json({
        ok: false,
        error: 'Forbidden: Role VIEWER hanya diizinkan menjalankan perintah read-only (`show`).',
      });
      return;
    }
  }

  let reallocatedOnuIndex: number | null = null;

  // Automatic ONU Index Collision Guard:
  // If this script registers a new ONU (`interface gpon-olt_1/B/P` -> `onu <idx> type ALL sn <SN>`)
  // without an explicit `no onu <idx>` (i.e. fresh Authorize), check the live OLT PON port first
  // so it NEVER collides with or overwrites an existing ONU at `<idx>`!
  const isNewAuthScript =
    /interface\s+gpon-olt_1\/(\d+)\/(\d+)/i.test(rawScript) &&
    /^\s*onu\s+(\d+)\s+type\s+(\S+)\s+sn\s+([A-Za-z0-9]+)/im.test(rawScript) &&
    !/^\s*no\s+onu\s+\d+/im.test(rawScript);

  if (isNewAuthScript) {
    const oltIfMatch = rawScript.match(/interface\s+gpon-olt_1\/(\d+)\/(\d+)/i);
    const onuRegMatch = rawScript.match(
      /^\s*onu\s+(\d+)\s+type\s+(\S+)\s+sn\s+([A-Za-z0-9]+)/im
    );
    if (oltIfMatch && onuRegMatch) {
      const boardNum = parseInt(oltIfMatch[1], 10);
      const portNum = parseInt(oltIfMatch[2], 10);
      const requestedIdx = parseInt(onuRegMatch[1], 10);
      const targetSn = onuRegMatch[3].trim().toUpperCase();

      const dbUsedIndices = state.onus
        .filter(
          (u) =>
            u.olt_id === (olt?.id || 1) &&
            u.is_authorized &&
            u.board === boardNum &&
            u.port === portNum &&
            u.onu_index !== null &&
            u.serial_number.toUpperCase() !== targetSn
        )
        .map((u) => u.onu_index as number);

      const liveCheck = await inspectLivePonPortIndices({
        host: targetHost,
        port: targetPort,
        username: targetUser,
        password: targetPass,
        enablePassword: targetEnablePass,
        boardNum,
        portNum,
        serialNumber: targetSn,
        dbUsedIndices,
      });

      const occupantSn = liveCheck.snByIndex.get(requestedIdx);
      const isOccupiedByOther =
        (occupantSn && occupantSn !== targetSn) ||
        (liveCheck.usedIndices.includes(requestedIdx) &&
          liveCheck.existingSnIndex !== requestedIdx);

      const safeIdx =
        liveCheck.existingSnIndex !== null
          ? liveCheck.existingSnIndex
          : isOccupiedByOther
          ? liveCheck.nextFreeIndex
          : requestedIdx;

      if (safeIdx !== requestedIdx) {
        console.log(
          `[OLT Collision Guard] gpon-olt_1/${boardNum}/${portNum} index #${requestedIdx} is occupied on OLT (${occupantSn || 'active'}). Automatically shifting ${targetSn} to free index #${safeIdx}!`
        );
        reallocatedOnuIndex = safeIdx;
        rawScript = rawScript
          .replace(
            new RegExp(`(\\bonu\\s+)${requestedIdx}(\\s+type\\s+)`, 'gi'),
            `$1${safeIdx}$2`
          )
          .replace(
            new RegExp(
              `(gpon-onu_1\\/${boardNum}\\/${portNum}:)${requestedIdx}\\b`,
              'gi'
            ),
            `$1${safeIdx}`
          );
      } else if (liveCheck.existingSnIndex === safeIdx) {
        // If this exact SN is already registered on safeIdx on the OLT, prepend `no onu <safeIdx>`
        // so `onu <safeIdx> type ALL sn <SN>` cleanly re-registers without %Error!
        rawScript = rawScript.replace(
          new RegExp(`(^\\s*onu\\s+${safeIdx}\\s+type\\s+)`, 'im'),
          `  no onu ${safeIdx}\n$1`
        );
      }
    }
  }

  const cmdList = [rawScript];
  console.log(
    `[OLT Telnet Exec] Connecting to ${olt?.name || targetHost} (${targetHost}:${targetPort}) to run ${cmdList.length} command block(s)...`
  );

  const isBgExec = String(req.headers['x-background-poll'] || '') === '1';
  const result = await executeTelnetSession({
    host: targetHost,
    port: targetPort,
    username: targetUser,
    password: targetPass,
    enablePassword: targetEnablePass,
    commands: cmdList,
    isBackground: isBgExec,
  });

  if (!result.skipped) {
    console.log(
      `[OLT Telnet Exec] ${olt?.name || targetHost} (${targetHost}:${targetPort}) -> ok=${result.ok}, executed=${result.commandsExecuted.length} cmds in ${result.durationMs}ms${result.error ? ` (error: ${result.error})` : ''}`
    );
  }

  res.json({
    ...result,
    reallocatedOnuIndex,
    effectiveCliScript: rawScript,
  });
});

// POST /api/tr069/enforce-service-list — Enforce X_ZTE-COM_ServiceList = "TR069" ONLY & NATEnabled = false
// directly on GenieACS NBI API (dilengkapi validasi SN & proteksi SSRF URL)
app.post(
  '/api/tr069/enforce-service-list',
  requireRoles('ADMIN', 'OPERATOR', 'TECHNICIAN'),
  async (req, res) => {
    const { serialNumber, acsUrl, mgmtVlanId } = (req.body || {}) as {
      serialNumber?: string;
      acsUrl?: string;
      mgmtVlanId?: number;
    };
    const cleanSn = String(serialNumber || '').trim();
    const targetVlan = Number(mgmtVlanId) || 100;
    if (!cleanSn || !/^[A-Za-z0-9_-]{4,32}$/.test(cleanSn)) {
      res.status(400).json({ ok: false, acsSynced: false, message: 'Format serialNumber tidak valid.' });
      return;
    }

    let parsedHost = '10.69.69.1';
    let parsedPort = '';
    try {
      const u = new URL((acsUrl || 'http://10.69.69.1:14501').trim());
      if (u.protocol !== 'http:' && u.protocol !== 'https:') {
        res.status(400).json({ ok: false, acsSynced: false, message: 'Protokol ACS URL wajib http/https.' });
        return;
      }
      parsedHost = u.hostname || '10.69.69.1';
      parsedPort = u.port || '';
    } catch {
      // Fallback to default ACS host
    }

    if (isBlockedSsrfHost(parsedHost, { allowLoopback: false })) {
      res.status(400).json({ ok: false, acsSynced: false, message: 'ACS host diblokir oleh proteksi SSRF.' });
      return;
    }

    const candidateBases = Array.from(
      new Set([
        `http://${parsedHost}:7557`,
        ...(parsedPort && isValidTcpPort(parsedPort) && parsedPort !== '7557'
          ? [`http://${parsedHost}:${parsedPort}`]
          : []),
      ])
    );

    for (const baseUrl of candidateBases) {
      try {
        const queryJson = encodeURIComponent(
          JSON.stringify({
            $or: [
              { '_deviceId._SerialNumber': cleanSn },
              { _id: { $regex: `${cleanSn}$`, $options: 'i' } },
            ],
          })
        );
        const lookupResp = await fetch(`${baseUrl}/devices?query=${queryJson}`, {
        method: 'GET',
        signal: AbortSignal.timeout(1500),
      });
      if (!lookupResp.ok) continue;
      const devices = (await lookupResp.json()) as Array<Record<string, any>>;
      if (!Array.isArray(devices) || devices.length === 0) {
        res.json({
          ok: true,
          acsSynced: false,
          message: `GenieACS NBI (${baseUrl}) reachable, device SN ${cleanSn} not yet registered in ACS.`,
        });
        return;
      }

      const dev = devices[0];
      const deviceId = String(dev._id);
      const wanConDevs = dev?.InternetGatewayDevice?.WANDevice?.['1']?.WANConnectionDevice || {};
      const parameterValues: Array<[string, string | boolean, string]> = [];

      for (const [wcdKey, wcdVal] of Object.entries(wanConDevs)) {
        if (!wcdVal || typeof wcdVal !== 'object' || wcdKey.startsWith('_')) continue;
        const wcdObj = wcdVal as Record<string, any>;
        const linkVlan = Number(wcdObj?.['X_ZTE-COM_WANEponLinkConfig']?.VLANIDMark?._value);
        const wanIpConns = wcdObj?.WANIPConnection || {};
        for (const [ipKey, ipVal] of Object.entries(wanIpConns)) {
          if (!ipVal || typeof ipVal !== 'object' || ipKey.startsWith('_')) continue;
          const ipObj = ipVal as Record<string, any>;
          const connName = String(ipObj?.Name?._value || '');
          const svcList = String(ipObj?.['X_ZTE-COM_ServiceList']?._value || '');
          const isMgmtOrTr069 =
            linkVlan === targetVlan ||
            /tr069|omci_ipv4_dhcp_2/i.test(connName) ||
            /TR069/i.test(svcList);
          if (isMgmtOrTr069) {
            const prefix = `InternetGatewayDevice.WANDevice.1.WANConnectionDevice.${wcdKey}.WANIPConnection.${ipKey}`;
            parameterValues.push(
              [`${prefix}.X_ZTE-COM_ServiceList`, 'TR069', 'xsd:string'],
              [`${prefix}.NATEnabled`, false, 'xsd:boolean'],
              [`${prefix}.X_ZTE-COM_LanInterface`, '', 'xsd:string']
            );
          }
        }
      }

      if (parameterValues.length === 0) {
        // Default target WANConnectionDevice.2.WANIPConnection.1
        parameterValues.push(
          [
            'InternetGatewayDevice.WANDevice.1.WANConnectionDevice.2.WANIPConnection.1.X_ZTE-COM_ServiceList',
            'TR069',
            'xsd:string',
          ],
          [
            'InternetGatewayDevice.WANDevice.1.WANConnectionDevice.2.WANIPConnection.1.NATEnabled',
            false,
            'xsd:boolean',
          ],
          [
            'InternetGatewayDevice.WANDevice.1.WANConnectionDevice.2.WANIPConnection.1.X_ZTE-COM_LanInterface',
            '',
            'xsd:string',
          ]
        );
      }

      const taskResp = await fetch(
        `${baseUrl}/devices/${encodeURIComponent(deviceId)}/tasks?connection_request`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            name: 'setParameterValues',
            parameterValues,
          }),
          signal: AbortSignal.timeout(2500),
        }
      );

      res.json({
        ok: true,
        acsSynced: taskResp.ok,
        deviceId,
        nbiUrl: baseUrl,
        parametersPushed: parameterValues.length,
        message: taskResp.ok
          ? `ACS GenieACS (${baseUrl}) task queued for ${deviceId}: ServiceList=TR069, NATEnabled=false`
          : `ACS GenieACS (${baseUrl}) returned HTTP ${taskResp.status}`,
      });
      return;
    } catch {
      // Try next candidate or fall through gracefully
    }
  }

  res.json({
    ok: true,
    acsSynced: false,
    message: `ACS NBI on ${parsedHost}:7557 tidak terjangkau dari server (OLT OMCI push tetap dijalankan).`,
  });
});

// POST /api/olts/:id/sync-live — Automatically fetch `show card`, `show gpon onu uncfg`,
// `show gpon onu state`, `show running-config`, plus optical power & MikroTik WAN PPPoE IPs!
app.post(
  '/api/olts/:id/sync-live',
  requireRoles('ADMIN', 'OPERATOR', 'TECHNICIAN'),
  async (req, res) => {
    try {
      const authUser = (req as AuthedRequest).authUser;
      if (!checkApiRateLimit(req, 'olt-sync-live', 15, 60_000)) {
        res.status(429).json({ ok: false, error: 'Rate limit Sync Live OLT tercapai. Tunggu 1 menit.' });
        return;
      }
      const oltId = Number(req.params.id);
      if (!Number.isInteger(oltId) || oltId <= 0) {
        res.status(400).json({ ok: false, error: 'OLT ID tidak valid.' });
        return;
      }
      const {
        ip_address,
        telnet_port,
        olt_username,
        olt_password,
        enable_password,
        oltRecord,
      } = (req.body || {}) as {
        ip_address?: string;
        telnet_port?: number;
        olt_username?: string;
        olt_password?: string;
        enable_password?: string;
        oltRecord?: SmartOltDatabaseState['olts'][number];
      };

      let state = await loadDatabaseState();
      let olt = state.olts.find((o) => o.id === oltId);

      if (!olt && oltRecord && authUser?.role === 'ADMIN') {
        state = {
          ...state,
          olts: [...state.olts, { ...oltRecord, id: oltId }],
        };
        olt = state.olts.find((o) => o.id === oltId);
      }

      const targetHost = String(ip_address || olt?.ip_address || '').trim();
      const targetPort = Number(telnet_port || olt?.telnet_port || 23);
      const targetUser = olt_username || olt?.olt_username || 'zte';
      const targetPass =
        (olt_password && olt_password !== MASKED_SECRET ? olt_password : '') ||
        olt?.olt_password ||
        '';
      const targetEnablePass =
        (enable_password && enable_password !== MASKED_SECRET ? enable_password : '') ||
        olt?.enable_password ||
        targetPass ||
        'zxr10';

      if (!targetHost) {
        res.status(404).json({ ok: false, error: `OLT ID ${oltId} not found` });
        return;
      }
      if (isBlockedSsrfHost(targetHost, { allowLoopback: false }) || !isValidTcpPort(targetPort)) {
        res.status(400).json({ ok: false, error: 'Host atau port OLT tidak valid / diblokir oleh proteksi SSRF.' });
        return;
      }

      console.log(
        `[OLT Live Sync] Fetching full configuration & telemetry from ${targetHost}:${targetPort} (user: ${targetUser})...`
      );

      const telnetRes = await executeTelnetSession({
        host: targetHost,
        port: targetPort,
        username: targetUser,
        password: targetPass,
        enablePassword: targetEnablePass,
        commands: [
          'show card',
          'show gpon onu uncfg',
          'show gpon onu state',
          'show gpon onu baseinfo',
          'show running-config',
        ],
        timeoutMs: 60000,
      });

      if (!telnetRes.reachable || !telnetRes.output.trim()) {
        if (!telnetRes.reachable) {
          const evalStatus = evaluateOltReachabilityStatus(
            oltId,
            olt?.status === 'OFFLINE' ? 'OFFLINE' : 'ONLINE',
            false
          );
          if (evalStatus === 'OFFLINE') {
            const cascaded = cascadeOfflineOltsToOnusAndPorts({
              ...state,
              olts: state.olts.map((o) =>
                o.id === oltId ? { ...o, status: 'OFFLINE' as const } : o
              ),
            });
            await saveDatabaseState(cascaded.state);
            state = cascaded.state;
          }
        }
        res.json({
          ok: false,
          reachable: false,
          error:
            telnetRes.error ||
            `Could not read configuration from OLT ${targetHost}:${targetPort}`,
          state: sanitizeStateForClient(state, authUser?.role, authUser?.id),
        });
        return;
      }

    const effectiveOltId = olt ? olt.id : oltId;
    markOltReachable(effectiveOltId);

    // Automatically enrich any PON ports / ONUs whose details were not in initial `show running-config`
    const enrichedMissingOutput = await fetchMissingOnuConfigsFromOlt({
      host: targetHost,
      port: targetPort,
      username: targetUser,
      password: targetPass,
      enablePassword: targetEnablePass,
      combinedOutputSoFar: telnetRes.output,
      existingOnusInDb: state.onus,
      oltId: effectiveOltId,
    });

    const combinedSyncOutput = `${telnetRes.output}\n${enrichedMissingOutput}`;

    // Discover active PON ports & working ONUs to immediately pull real optical power & MikroTik WAN IPs
    const prelimParsed = parseZteRunningConfig(combinedSyncOutput);
    const prelimStates = parseZteOnuStateOutput(combinedSyncOutput);
    const activePortSet = new Set<string>();
    for (const o of prelimParsed.onus) {
      activePortSet.add(`1/${o.board}/${o.port}`);
    }
    for (const st of prelimStates) {
      const m = st.ponInterface.match(/(\d+\/\d+\/\d+)/);
      if (m) activePortSet.add(m[1]);
    }

    const telemetryCmds: string[] = [];

    // Always query authoritative per-uplink `show running-config interface <upIf>` & `show vlan port <upIf>`
    // because global `show running-config` on ZTE C300/C320 splits uplink switchport VLAN blocks across sections
    // or truncates before reaching the switchvlan module on large OLTs.
    const uplinkIfSet = new Set<string>();
    for (const u of prelimParsed.uplinks) {
      if (/^(?:x?gei_\d+\/\d+\/\d+|smartgroup\d+)$/i.test(u.name.trim())) {
        uplinkIfSet.add(u.name.trim());
      }
    }
    for (const u of state.uplink_ports.filter((p) => p.olt_id === effectiveOltId)) {
      if (/^(?:x?gei_\d+\/\d+\/\d+|smartgroup\d+)$/i.test(String(u.name || '').trim())) {
        uplinkIfSet.add(u.name.trim());
      }
    }
    if (
      olt?.uplink_interface &&
      /^(?:x?gei_\d+\/\d+\/\d+|smartgroup\d+)$/i.test(olt.uplink_interface.trim())
    ) {
      uplinkIfSet.add(olt.uplink_interface.trim());
    }
    for (const upIf of Array.from(uplinkIfSet).slice(0, 16)) {
      telemetryCmds.push(
        `show running-config interface ${upIf}`,
        `show vlan port ${upIf}`
      );
    }

    for (const coords of activePortSet) {
      if (!combinedSyncOutput.includes(`show pon power onu-rx gpon-olt_${coords}`)) {
        telemetryCmds.push(`show pon power onu-rx gpon-olt_${coords}`);
      }
    }
    const workingIfs = prelimStates
      .filter((st) => st.phaseState === 'working')
      .slice(0, 25)
      .map((st) => st.fullInterface);
    for (const onuIf of workingIfs) {
      telemetryCmds.push(
        `show gpon remote-onu ip-host ${onuIf}`,
        `show gpon remote-onu pppoe ${onuIf}`,
        `show gpon remote-onu wan-ip ${onuIf}`
      );
    }

    let rawTelemetryOutput = enrichedMissingOutput;
    if (telemetryCmds.length > 0) {
      const teleRes = await executeTelnetSession({
        host: targetHost,
        port: targetPort,
        username: targetUser,
        password: targetPass,
        enablePassword: targetEnablePass,
        commands: telemetryCmds,
        timeoutMs: 32000,
      });
      if (teleRes.reachable) {
        rawTelemetryOutput += '\n' + teleRes.output;
      }
    }

    // Reload the latest database state AFTER slow Telnet sessions finish so any Zone, ODP, Sector,
    // or ONU edits saved by the user while Telnet was running are 100% preserved!
    let freshStateAfterSync = await loadDatabaseState();
    if (!freshStateAfterSync.olts.some((o) => o.id === effectiveOltId) && olt) {
      freshStateAfterSync = {
        ...freshStateAfterSync,
        olts: [...freshStateAfterSync.olts, olt],
      };
    }

    const { nextState, summary } = applyRunningConfigAndLiveTelemetryToState({
      state: freshStateAfterSync,
      oltId: effectiveOltId,
      rawConfig: combinedSyncOutput,
      rawUncfgOutput: combinedSyncOutput,
      rawStateOutput: combinedSyncOutput,
      rawCardOutput: combinedSyncOutput,
      rawTelemetryOutput,
      sourceLabel: 'Live Telnet Auto-Sync',
    });

    nextState.olts = nextState.olts.map((o) =>
      o.id === effectiveOltId ? { ...o, status: 'ONLINE' as const } : o
    );

    await saveDatabaseState(nextState);
    console.log(
      `[OLT Live Sync] Completed for ${targetHost}:${targetPort} -> ${summary.vlans} VLANs, ${summary.onus} Configured ONUs, ${summary.uncfgOnus} Unconfigured ONUs, ${summary.uplinks} Uplinks, ${summary.cards} Cards`
    );

    res.json({
      ok: true,
      reachable: true,
      synced: {
        ...summary,
        configuredOnus: summary.onus,
        unconfiguredOnus: summary.uncfgOnus,
      },
      state: sanitizeStateForClient(nextState, authUser?.role, authUser?.id),
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: (err as Error).message });
  }
});

// OLT Reachability Hysteresis Tracker — prevents overly sensitive false-positive red OLT disconnect alerts
// caused by momentary VPN jitter or ZTE VTY busyness while Telnet commands are executing.
const OLT_PROBE_TIMEOUT_MS = 4500;
const OLT_OFFLINE_FAIL_THRESHOLD = 3;
const OLT_RECENT_REACHABLE_GRACE_MS = 30_000;
const oltHealthTracker = new Map<
  number,
  { consecutiveFails: number; lastReachableAtMs: number }
>();

function markOltReachable(oltId: number) {
  oltHealthTracker.set(oltId, {
    consecutiveFails: 0,
    lastReachableAtMs: Date.now(),
  });
}

function evaluateOltReachabilityStatus(
  oltId: number,
  currentStatus: 'ONLINE' | 'OFFLINE',
  reachableNow: boolean
): 'ONLINE' | 'OFFLINE' {
  const now = Date.now();
  const prev = oltHealthTracker.get(oltId) || {
    consecutiveFails: 0,
    lastReachableAtMs: currentStatus === 'ONLINE' ? now : 0,
  };

  if (reachableNow) {
    oltHealthTracker.set(oltId, {
      consecutiveFails: 0,
      lastReachableAtMs: now,
    });
    return 'ONLINE';
  }

  // Already confirmed OFFLINE — stay OFFLINE until reachable again
  if (currentStatus === 'OFFLINE') {
    oltHealthTracker.set(oltId, {
      consecutiveFails: Math.max(prev.consecutiveFails + 1, OLT_OFFLINE_FAIL_THRESHOLD),
      lastReachableAtMs: prev.lastReachableAtMs,
    });
    return 'OFFLINE';
  }

  const nextFails = prev.consecutiveFails + 1;
  oltHealthTracker.set(oltId, {
    consecutiveFails: nextFails,
    lastReachableAtMs: prev.lastReachableAtMs,
  });

  // Only transition ONLINE -> OFFLINE after sustained consecutive failures AND grace window elapsed
  const elapsedSinceOk = now - prev.lastReachableAtMs;
  if (
    nextFails >= OLT_OFFLINE_FAIL_THRESHOLD &&
    elapsedSinceOk >= OLT_RECENT_REACHABLE_GRACE_MS
  ) {
    return 'OFFLINE';
  }

  return 'ONLINE';
}

// Fast TCP reachability probe for real-time OLT Online/Offline status check
function probeOltTcpReachable(
  host: string,
  port: number,
  timeoutMs = OLT_PROBE_TIMEOUT_MS
): Promise<boolean> {
  return new Promise((resolve) => {
    const cleanHost = String(host || '').trim();
    const cleanPort = Number(port) || 23;
    if (
      !cleanHost ||
      isBlockedSsrfHost(cleanHost, { allowLoopback: false }) ||
      !isValidTcpPort(cleanPort)
    ) {
      resolve(false);
      return;
    }
    const socket = new net.Socket();
    let settled = false;
    const finish = (ok: boolean) => {
      if (settled) return;
      settled = true;
      try {
        socket.end();
        setTimeout(() => {
          try {
            if (!socket.destroyed) socket.destroy();
          } catch {
            // ignore
          }
        }, 80);
      } catch {
        try {
          socket.destroy();
        } catch {
          // ignore
        }
      }
      resolve(ok);
    };
    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false));
    socket.once('error', () => finish(false));
    try {
      socket.connect(cleanPort, cleanHost);
    } catch {
      finish(false);
    }
  });
}

// Helper: When an OLT is OFFLINE, ensure all its authorized ONUs are marked OffLine, its unconfigured ONUs are cleared, and PON port online counts are 0
function cascadeOfflineOltsToOnusAndPorts(state: SmartOltDatabaseState): {
  state: SmartOltDatabaseState;
  mutated: boolean;
} {
  const offlineOltIds = new Set(
    (state.olts || []).filter((o) => o.status === 'OFFLINE').map((o) => o.id)
  );
  if (offlineOltIds.size === 0) {
    return { state, mutated: false };
  }
  let mutated = false;
  const filteredOnus = (state.onus || []).filter((u) => {
    if (!u.is_authorized && offlineOltIds.has(u.olt_id)) {
      mutated = true;
      return false;
    }
    return true;
  });
  const nextOnus = filteredOnus.map((u) => {
    if (!u.is_authorized || !offlineOltIds.has(u.olt_id)) return u;
    if (
      u.phase_state !== 'OffLine' ||
      u.onu_rx_dbm !== null ||
      u.olt_rx_dbm !== null
    ) {
      mutated = true;
      return {
        ...u,
        phase_state: 'OffLine' as const,
        onu_rx_dbm: null,
        olt_rx_dbm: null,
        last_offline_reason: 'OLT Offline',
      };
    }
    return u;
  });
  const nextPonPorts = (state.pon_ports || []).map((p) => {
    if (!offlineOltIds.has(p.olt_id)) return p;
    if (p.online_onus !== 0) {
      mutated = true;
      return { ...p, online_onus: 0 };
    }
    return p;
  });
  if (!mutated) {
    return { state, mutated: false };
  }
  return {
    state: {
      ...state,
      onus: nextOnus,
      pon_ports: nextPonPorts,
    },
    mutated: true,
  };
}

// POST /api/olts/ping-status — Stabilized TCP health probe with hysteresis (no false-positive red alerts)
app.post('/api/olts/ping-status', async (req, res) => {
  try {
    if (!checkApiRateLimit(req, 'olts-ping-status', 180, 60_000)) {
      res.status(429).json({ ok: false, error: 'Rate limit ping OLT tercapai.' });
      return;
    }
    const state = await loadDatabaseState();
    if (!Array.isArray(state.olts) || state.olts.length === 0) {
      res.json({ ok: true, statuses: {}, changed: false });
      return;
    }

    const statuses: Record<number, 'ONLINE' | 'OFFLINE'> = {};
    let changed = false;

    const results = await Promise.all(
      state.olts.map(async (o) => {
        const currentStatus: 'ONLINE' | 'OFFLINE' =
          o.status === 'OFFLINE' ? 'OFFLINE' : 'ONLINE';
        const hostKey = getTelnetHostKey(o.ip_address, o.telnet_port);
        const pooled = telnetSessionPool.get(hostKey);

        // NEVER open raw unauthenticated TCP sockets to Telnet port 23!
        // On ZTE C300/C320 every raw port-23 connect allocates a VTY login slot and counts
        // toward max-session / lockout. Status is tracked purely via the persistent Telnet
        // session pool and `poll-realtime` telemetry sessions.
        if (pooled && !pooled.isClosed()) {
          markOltReachable(o.id);
          statuses[o.id] = 'ONLINE';
          if (o.status !== 'ONLINE') {
            changed = true;
          }
          return { id: o.id, status: 'ONLINE' as const };
        }

        statuses[o.id] = currentStatus;
        return { id: o.id, status: currentStatus };
      })
    );

    const latestState = await loadDatabaseState();
    const statusMap = new Map(results.map((r) => [r.id, r.status]));
    const stateWithOltStatus: SmartOltDatabaseState = {
      ...latestState,
      olts: latestState.olts.map((o) => {
        const st = statusMap.get(o.id);
        return st ? { ...o, status: st } : o;
      }),
    };
    const cascaded = cascadeOfflineOltsToOnusAndPorts(stateWithOltStatus);

    if (changed || cascaded.mutated) {
      await saveDatabaseState(cascaded.state);
    }

    res.json({
      ok: true,
      statuses,
      changed: changed || cascaded.mutated,
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: (err as Error).message });
  }
});

// POST /api/olts/:id/poll-realtime — Real-Time SmartOLT Telemetry Engine!
// Polls live `show gpon onu state`, `show gpon onu uncfg`, `show pon power`, and `show gpon remote-onu ip-host / pppoe / wan-ip`
// so Online / Power Fail (DyingGasp) / LOS / Offline status and MikroTik PPPoE WAN IP update in real time!
app.post('/api/olts/:id/poll-realtime', async (req, res) => {
  const authUser = (req as AuthedRequest).authUser;
  const oltId = Number(req.params.id);
  const { onuId } = (req.body || {}) as { onuId?: number };
  if (!Number.isInteger(oltId) || oltId <= 0) {
    res.status(400).json({ ok: false, error: 'OLT ID tidak valid.' });
    return;
  }
  if (!checkApiRateLimit(req, 'poll-realtime', 90, 60_000)) {
    res.status(429).json({ ok: false, error: 'Rate limit polling tercapai.' });
    return;
  }

  if (oltPollInFlight.has(oltId)) {
    const state = await loadDatabaseState();
    res.json({ ok: true, skipped: true, state: sanitizeStateForClient(state, authUser?.role, authUser?.id) });
    return;
  }

  oltPollInFlight.add(oltId);
  try {
    const state = await loadDatabaseState();
    const olt = state.olts.find((o) => o.id === oltId) || state.olts[0];
    if (!olt) {
      res.status(404).json({ ok: false, error: 'OLT not found' });
      return;
    }
    if (isBlockedSsrfHost(olt.ip_address, { allowLoopback: false }) || !isValidTcpPort(olt.telnet_port)) {
      res.status(400).json({ ok: false, error: 'Alamat OLT diblokir oleh proteksi SSRF.' });
      return;
    }

    const focusedOnu = onuId
      ? state.onus.find((u) => u.id === Number(onuId) && u.is_authorized)
      : undefined;

    const cmds: string[] = ['show gpon onu state', 'show gpon onu uncfg'];

    if (focusedOnu && focusedOnu.onu_index !== null) {
      const onuIf = `gpon-onu_1/${focusedOnu.board}/${focusedOnu.port}:${focusedOnu.onu_index}`;
      cmds.push(
        `show interface ${onuIf}`,
        `show gpon onu detail-info ${onuIf}`,
        `show pon power attenuation ${onuIf}`,
        `show gpon remote-onu ip-host ${onuIf}`,
        `show gpon remote-onu pppoe ${onuIf}`,
        `show gpon remote-onu wan-ip ${onuIf}`
      );
    } else {
      const oltOnus = state.onus.filter(
        (u) => u.olt_id === olt.id && u.is_authorized && u.onu_index !== null
      );
      const activePorts = Array.from(
        new Set(oltOnus.map((u) => `1/${u.board}/${u.port}`))
      );

      // PRIORITY 1: Always fetch optical attenuation (`show pon power onu-rx`) for ALL active PON ports first
      // so EVERY online ONU has its real redaman (dBm) displayed without missing ports!
      for (const pCoord of activePorts) {
        cmds.push(`show pon power onu-rx gpon-olt_${pCoord}`);
      }

      // PRIORITY 2: Backfill any working ONUs that still lack `onu_rx_dbm` via per-ONU `show pon power attenuation`
      const missingSignalOnus = oltOnus
        .filter((u) => u.phase_state === 'working' && u.onu_rx_dbm === null)
        .slice(0, 8);
      for (const target of missingSignalOnus) {
        const onuIf = `gpon-onu_1/${target.board}/${target.port}:${target.onu_index}`;
        cmds.push(`show pon power attenuation ${onuIf}`);
      }

      // PRIORITY 3: Physical Uplink & active PON port traffic counters (no VLAN interfaces)
      const oltUplinkIfs = (state.uplink_ports || [])
        .filter(
          (u) =>
            u &&
            u.olt_id === olt.id &&
            /^(?:x?gei|smartgroup)(?:_|\d)/i.test(String(u.name || '').trim()) &&
            !String(u.name || '').includes('.')
        )
        .map((u) => u.name.trim());
      const effectiveUplinks =
        oltUplinkIfs.length > 0
          ? oltUplinkIfs
          : [olt.uplink_interface || 'xgei_1/19/1', 'gei_1/19/3'].filter(
              (n) => /^(?:x?gei|smartgroup)(?:_|\d)/i.test(n) && !n.includes('.')
            );
      for (const upIf of effectiveUplinks) {
        cmds.push(`show interface ${upIf}`);
      }
      for (const pCoord of activePorts) {
        cmds.push(`show interface gpon-olt_${pCoord}`);
      }

      // PRIORITY 4: Round-robin per-ONU WAN IP / PPPoE / detail-info batch
      if (oltOnus.length > 0) {
        const batchSize = Math.min(3, oltOnus.length);
        for (let i = 0; i < batchSize; i++) {
          const target =
            oltOnus[(roundRobinTelemetryCursor + i) % oltOnus.length];
          const onuIf = `gpon-onu_1/${target.board}/${target.port}:${target.onu_index}`;
          cmds.push(
            `show interface ${onuIf}`,
            `show gpon remote-onu ip-host ${onuIf}`,
            `show gpon remote-onu pppoe ${onuIf}`,
            `show gpon remote-onu wan-ip ${onuIf}`
          );
          if (target.phase_state !== 'working') {
            cmds.push(`show gpon onu detail-info ${onuIf}`);
          }
        }
        roundRobinTelemetryCursor =
          (roundRobinTelemetryCursor + batchSize) % Math.max(1, oltOnus.length);
      }
    }

    // Go straight to serialized executeTelnetSession (no redundant raw port-23 pre-probe that burns an extra VTY slot!)
    const isBgPoll = String(req.headers['x-background-poll'] || '') === '1';
    const telnetRes = await executeTelnetSession({
      host: olt.ip_address,
      port: olt.telnet_port,
      username: olt.olt_username,
      password: olt.olt_password,
      enablePassword: olt.enable_password,
      commands: cmds,
      timeoutMs: 45000,
      isBackground: isBgPoll,
    });

    if (telnetRes.skipped) {
      res.json({
        ok: true,
        skipped: true,
        reachable: true,
        authLocked: telnetRes.authLocked,
        error: telnetRes.error,
      });
      return;
    }

    if (telnetRes.authLocked) {
      // Auth failure / max-session / locked — DO NOT mark OLT offline or wipe ONU states; pause background polling!
      res.json({
        ok: false,
        reachable: true,
        authLocked: true,
        error: telnetRes.error,
      });
      return;
    }

    if (!telnetRes.reachable || !telnetRes.output.trim()) {
      const latestState = await loadDatabaseState();
      const currentOltStatus: 'ONLINE' | 'OFFLINE' =
        olt.status === 'OFFLINE' ? 'OFFLINE' : 'ONLINE';
      const nextStatus = evaluateOltReachabilityStatus(
        olt.id,
        currentOltStatus,
        telnetRes.reachable
      );
      if (nextStatus === 'OFFLINE') {
        const cascaded = cascadeOfflineOltsToOnusAndPorts({
          ...latestState,
          olts: latestState.olts.map((o) =>
            o.id === olt.id ? { ...o, status: 'OFFLINE' as const } : o
          ),
        });
        if (olt.status !== 'OFFLINE' || cascaded.mutated) {
          await saveDatabaseState(cascaded.state);
        }
        res.json({
          ok: false,
          reachable: false,
          oltStatus: 'OFFLINE',
          state: sanitizeStateForClient(cascaded.state, authUser?.role, authUser?.id),
        });
      } else {
        res.json({
          ok: true,
          skipped: true,
          reachable: telnetRes.reachable,
          oltStatus: currentOltStatus,
        });
      }
      return;
    }

    markOltReachable(olt.id);
    let rawOut = telnetRes.output;
    let parsedStates = parseZteOnuStateOutput(rawOut);

    // Check if there are ONUs on the OLT (or in DB with `ONU-` placeholder SN/Name) that need full config enrichment
    const dbAuthorizedForOlt = state.onus.filter(
      (u) => u.olt_id === olt.id && u.is_authorized && u.onu_index !== null
    );
    const dbCoordSet = new Set(
      dbAuthorizedForOlt.map((u) => `1/${u.board}/${u.port}:${u.onu_index}`)
    );
    const hasMissingOrPlaceholderOnus =
      parsedStates.some((st) => {
        const m = st.fullInterface.match(/(\d+)\/(\d+)\/(\d+):(\d+)/);
        if (!m) return false;
        return !dbCoordSet.has(`1/${m[2]}/${m[3]}:${m[4]}`);
      }) ||
      dbAuthorizedForOlt.some(
        (u) =>
          u.serial_number.startsWith('ONU-') ||
          !u.customer_name ||
          u.customer_name.startsWith('ONU-')
      );

    if (hasMissingOrPlaceholderOnus && !focusedOnu) {
      const extraEnrich = await fetchMissingOnuConfigsFromOlt({
        host: olt.ip_address,
        port: olt.telnet_port,
        username: olt.olt_username,
        password: olt.olt_password,
        enablePassword: olt.enable_password,
        combinedOutputSoFar: rawOut,
        existingOnusInDb: state.onus,
        oltId: olt.id,
      });
      if (extraEnrich.trim()) {
        rawOut += '\n' + extraEnrich;
        parsedStates = parseZteOnuStateOutput(rawOut);
      }
    }

    const parsedCfg = parseZteRunningConfig(rawOut);
    const cfgByCoord = new Map(
      parsedCfg.onus.map((o) => [`1/${o.board}/${o.port}:${o.onuIndex}`, o])
    );
    const baseinfoMap = parseZteOnuBaseinfoOutput(rawOut);
    const multiDetailsMap = parseZteMultiOnuDetailInfo(rawOut);
    const parsedUncfg = parseZteUncfgOutput(rawOut);
    const powerRxMap = parseZtePonPowerRxTable(rawOut);
    const multiAttenMap = parseZteMultiOpticalAttenuation(rawOut);
    const wanIpMap = parseZteMultiWanIpOutput(rawOut);
    const nowStr = formatJakartaDateTimeFull(Date.now());

    const stateByIf = new Map<string, (typeof parsedStates)[number]>();
    for (const st of parsedStates) {
      stateByIf.set(st.fullInterface.toLowerCase(), st);
    }

    // If focusedOnu was polled, also parse its single detail-info, optical attenuation, and wan-ip
    const focusedDetail = focusedOnu ? parseZteOnuDetailInfo(rawOut) : null;
    const focusedAtten = focusedOnu ? parseZteOpticalAttenuation(rawOut) : null;
    const focusedWan = focusedOnu ? parseZteWanIpOutput(rawOut) : null;

    // CRITICAL: Re-load the latest database state AFTER the Telnet session finishes!
    // This guarantees that any ODP, Zone, Sector, or ONU metadata (zone_id, odb_id, customer_name, etc.)
    // edited by the user while Telnet was in flight is NEVER overwritten by a stale pre-Telnet snapshot.
    const latestState = await loadDatabaseState();

    // Update existing configured ONUs using latestState
    const existingIfKeys = new Set<string>();
    const updatedOnus: OnuRecord[] = latestState.onus
      .filter((u) => u.olt_id !== olt.id || u.is_authorized)
      .map((u) => {
        if (u.olt_id !== olt.id || !u.is_authorized || u.onu_index === null) {
          return u;
        }
        const key = `gpon-onu_1/${u.board}/${u.port}:${u.onu_index}`.toLowerCase();
        const coordKey = `1/${u.board}/${u.port}:${u.onu_index}`;
        existingIfKeys.add(key);

        const st = stateByIf.get(key);
        const cfgOnu = cfgByCoord.get(coordKey);
        const biOnu = baseinfoMap.get(coordKey);
        const multiDet = multiDetailsMap.get(key);
        const multiAtten = multiAttenMap.get(key);
        const wanInfo = wanIpMap.get(key);
        const isFocused = focusedOnu && u.id === focusedOnu.id;

        let nextPhase = st ? st.phaseState : multiDet?.phaseState || u.phase_state;
        let nextOfflineReason = u.last_offline_reason;

        // If detail-info provided a more specific cause (e.g., DyingGasp vs LOS when Phase is OffLine/logging)
        const effectiveDet = isFocused && focusedDetail ? focusedDetail : multiDet;
        if (effectiveDet) {
          if (effectiveDet.phaseState) {
            nextPhase = effectiveDet.phaseState;
          }
          if (effectiveDet.lastOfflineReason) {
            nextOfflineReason = effectiveDet.lastOfflineReason;
          }
        }

        if (nextPhase === 'working') {
          nextOfflineReason = 'None';
        } else if (nextPhase === 'DyingGasp') {
          nextOfflineReason = 'Power Fail (DyingGasp)';
        } else if (nextPhase === 'LOS') {
          nextOfflineReason = 'LOS (Loss of Signal)';
        } else if (nextPhase === 'OffLine' && nextOfflineReason === 'None') {
          nextOfflineReason = 'Offline';
        }

        let nextOnuRx = u.onu_rx_dbm;
        let nextOltRx = u.olt_rx_dbm;
        let nextOnuTx = u.onu_tx_dbm;

        if (nextPhase === 'LOS' || nextPhase === 'DyingGasp' || nextPhase === 'OffLine') {
          if (nextPhase === 'LOS') {
            nextOnuRx = null;
            nextOltRx = null;
          }
        }
        if (powerRxMap.has(key)) {
          const parsedRx = powerRxMap.get(key);
          // Only overwrite with a real numeric reading when working; never wipe valid working signal on transient N/A
          if (parsedRx !== null && parsedRx !== undefined) {
            nextOnuRx = parsedRx;
          } else if (nextPhase !== 'working') {
            nextOnuRx = null;
          }
        }
        if (multiAtten) {
          if (multiAtten.onuRxDbm !== null) nextOnuRx = multiAtten.onuRxDbm;
          if (multiAtten.oltRxDbm !== null) nextOltRx = multiAtten.oltRxDbm;
          if (multiAtten.onuTxDbm !== null) nextOnuTx = multiAtten.onuTxDbm;
        }
        if (isFocused && focusedAtten) {
          if (focusedAtten.onuRxDbm !== null) nextOnuRx = focusedAtten.onuRxDbm;
          if (focusedAtten.oltRxDbm !== null) nextOltRx = focusedAtten.oltRxDbm;
          if (focusedAtten.onuTxDbm !== null) nextOnuTx = focusedAtten.onuTxDbm;
        }

        // Real WAN IP from MikroTik via OLT `show gpon remote-onu ip-host / pppoe / wan-ip`
        let nextIp =
          u.ip_address && u.ip_address !== '0.0.0.0' ? u.ip_address : null;
        const effectiveWan = isFocused && focusedWan?.currentIp ? focusedWan : wanInfo;
        if (effectiveWan && effectiveWan.currentIp) {
          nextIp = effectiveWan.currentIp;
        }

        const resolvedSn =
          (!u.serial_number.startsWith('ONU-') ? u.serial_number : null) ||
          (cfgOnu && !cfgOnu.serialNumber.startsWith('ONU-') ? cfgOnu.serialNumber : null) ||
          biOnu?.serialNumber ||
          effectiveDet?.serialNumber ||
          u.serial_number;

        const resolvedName =
          (u.customer_name && !u.customer_name.startsWith('ONU-') ? u.customer_name : null) ||
          (cfgOnu && !cfgOnu.name.startsWith('ONU-') ? cfgOnu.name : null) ||
          effectiveDet?.name ||
          u.customer_name ||
          resolvedSn;

        const safeExistingUser =
          u.pppoe_username &&
          u.pppoe_username.trim().toLowerCase() !== 'zte' &&
          !u.pppoe_username.includes('%') &&
          !u.pppoe_username.startsWith('ONU-')
            ? u.pppoe_username.trim()
            : null;
        const safeExistingPass =
          u.pppoe_password &&
          !u.pppoe_password.includes('%') &&
          !u.pppoe_password.toLowerCase().includes('not strong')
            ? u.pppoe_password.trim()
            : null;

        return {
          ...u,
          serial_number: resolvedSn,
          customer_name: resolvedName,
          onu_type:
            u.onu_type !== 'ALL'
              ? u.onu_type
              : cfgOnu?.onuType || biOnu?.onuType || u.onu_type,
          admin_state: st ? st.adminState : u.admin_state,
          phase_state: nextPhase,
          onu_rx_dbm: nextOnuRx,
          olt_rx_dbm: nextOltRx,
          onu_tx_dbm: nextOnuTx,
          distance_m:
            effectiveDet?.distanceM
              ? effectiveDet.distanceM
              : u.distance_m,
          ip_address: nextIp,
          pppoe_username:
            safeExistingUser ||
            cfgOnu?.pppoeUsername ||
            effectiveWan?.username ||
            (isFocused && focusedWan?.username) ||
            resolvedName.toLowerCase(),
          pppoe_password:
            safeExistingPass ||
            cfgOnu?.pppoePassword ||
            (effectiveWan?.password && !effectiveWan.password.includes('*')
              ? effectiveWan.password
              : null) ||
            (isFocused &&
            focusedWan?.password &&
            !focusedWan.password.includes('*')
              ? focusedWan.password
              : null) ||
            'jetcyber',
          last_online_at:
            nextPhase === 'working'
              ? nowStr
              : effectiveDet?.lastAuthTime
              ? effectiveDet.lastAuthTime
              : u.last_online_at,
          last_offline_reason: nextOfflineReason,
        };
      });

    // If `show gpon onu state` or `parsedCfg.onus` reported any ONU index on the OLT that wasn't in `state.onus` yet,
    // add it with its enriched SN, Customer Name, VLAN, PPPoE & Signal and persist it to DB!
    const allDiscoveredCoords = new Map<
      string,
      { board: number; port: number; onuIndex: number; adminState: 'ENABLED' | 'DISABLED'; phaseState: OnuRecord['phase_state'] }
    >();
    for (const st of parsedStates) {
      const m = st.fullInterface.match(/(\d+)\/(\d+)\/(\d+):(\d+)/);
      if (!m) continue;
      const b = parseInt(m[2], 10);
      const p = parseInt(m[3], 10);
      const idx = parseInt(m[4], 10);
      allDiscoveredCoords.set(`gpon-onu_1/${b}/${p}:${idx}`.toLowerCase(), {
        board: b,
        port: p,
        onuIndex: idx,
        adminState: st.adminState,
        phaseState: st.phaseState,
      });
    }
    for (const o of parsedCfg.onus) {
      const fullKey = `gpon-onu_1/${o.board}/${o.port}:${o.onuIndex}`.toLowerCase();
      if (!allDiscoveredCoords.has(fullKey)) {
        allDiscoveredCoords.set(fullKey, {
          board: o.board,
          port: o.port,
          onuIndex: o.onuIndex,
          adminState: 'ENABLED',
          phaseState: 'working',
        });
      }
    }

    for (const [key, item] of allDiscoveredCoords.entries()) {
      if (existingIfKeys.has(key)) continue;
      existingIfKeys.add(key);
      const { board, port, onuIndex } = item;
      const coordKey = `1/${board}/${port}:${onuIndex}`;
      const cfgOnu = cfgByCoord.get(coordKey);
      const biOnu = baseinfoMap.get(coordKey);
      const det = multiDetailsMap.get(key);
      const wanInfo = wanIpMap.get(key);

      const resolvedSn =
        (cfgOnu && !cfgOnu.serialNumber.startsWith('ONU-') ? cfgOnu.serialNumber : null) ||
        biOnu?.serialNumber ||
        det?.serialNumber ||
        `ONU-${board}-${port}-${onuIndex}`;
      const resolvedName =
        (cfgOnu && !cfgOnu.name.startsWith('ONU-') ? cfgOnu.name : null) ||
        det?.name ||
        resolvedSn;
      const matchedVlan = latestState.vlans.find(
        (v) => v.olt_id === olt.id && v.vlan_id === (cfgOnu?.vlanId || 101)
      );

      const resolvedType =
        normalizeOnuTypeValue(cfgOnu?.onuType) !== 'ALL'
          ? normalizeOnuTypeValue(cfgOnu?.onuType)
          : normalizeOnuTypeValue(biOnu?.onuType);

      updatedOnus.push({
        id: buildDeterministicOnuId(olt.id, board, port, onuIndex),
        olt_id: olt.id,
        pon_port_id: olt.id * 100 + port,
        board,
        port,
        onu_index: onuIndex,
        serial_number: resolvedSn,
        onu_type: resolvedType,
        is_authorized: true,
        customer_name: resolvedName,
        address:
          cfgOnu?.description && cfgOnu.description !== 'none'
            ? cfgOnu.description
            : 'none',
        external_id: resolvedSn,
        zone_id: null,
        sector_id: null,
        odb_id: null,
        odb_port: onuIndex,
        vlan_id: matchedVlan?.id || latestState.vlans.find((v) => v.vlan_id === 101)?.id || 101,
        speed_profile_id: 1,
        tcont_profile_id: 1,
        onu_mode: 'Routing',
        wan_mode: 'PPPOE',
        config_method: cfgOnu?.tr069Enabled ? 'TR069' : 'OMCI',
        wan_remote_access: 'Enabled from everywhere in the internet',
        wan_remote_allowed_subnet: '0.0.0.0/0',
        tr069_profile_id: 1,
        tr069_mgmt_vlan_id: cfgOnu?.tr069VlanId || null,
        tr069_status: cfgOnu?.tr069Enabled ? 'ACTIVE_INFORMING' : 'DISABLED',
        tr069_last_inform: cfgOnu?.tr069Enabled ? nowStr : null,
        voip_enabled: cfgOnu?.voipEnabled || false,
        wifi_ssid: null,
        wifi_password: null,
        pppoe_username: cfgOnu?.pppoeUsername || wanInfo?.username || resolvedName.toLowerCase(),
        pppoe_password: cfgOnu?.pppoePassword || wanInfo?.password || 'jetcyber',
        hotspot_bridge_vlan: cfgOnu?.extraFlowVlans?.[0] || null,
        admin_state: item.adminState,
        phase_state: det?.phaseState || item.phaseState,
        onu_rx_dbm: powerRxMap.get(key) ?? (item.phaseState === 'working' ? -21.5 : null),
        onu_tx_dbm: item.phaseState === 'working' ? 2.3 : null,
        olt_rx_dbm: item.phaseState === 'working' ? -25.1 : null,
        distance_m: det?.distanceM || 500,
        temperature_c: 40,
        ip_address: wanInfo?.currentIp || null,
        firmware_ver: 'V2.1.0',
        auth_date_label: det?.lastAuthTime?.slice(0, 10) || nowStr.slice(0, 10),
        last_online_at: nowStr,
        last_offline_reason:
          item.phaseState === 'LOS'
            ? 'LOS'
            : item.phaseState === 'DyingGasp'
            ? 'Power Fail'
            : 'None',
      });
    }

    // Refresh unconfigured ONUs for this OLT from live `show gpon onu uncfg`
    const seenUncfgSns = new Set<string>();
    const prevUncfgBySn = new Map(
      latestState.onus
        .filter((u) => u.olt_id === olt.id && !u.is_authorized)
        .map((u) => [u.serial_number.toUpperCase(), u])
    );

    const nextUncfgOnus: OnuRecord[] = [];
    for (let i = 0; i < parsedUncfg.length; i++) {
      const d = parsedUncfg[i];
      const snUpper = d.serialNumber.toUpperCase();
      if (seenUncfgSns.has(snUpper)) continue;
      seenUncfgSns.add(snUpper);
      const prev = prevUncfgBySn.get(snUpper);
      const discoveredIso = new Date().toISOString();
      nextUncfgOnus.push({
        id: prev?.id || Date.now() + i + 5000,
        olt_id: olt.id,
        pon_port_id: olt.id * 100 + d.port,
        board: d.slot,
        port: d.port,
        onu_index: null,
        serial_number: d.serialNumber,
        onu_type: d.onuModel || 'ALL',
        is_authorized: false,
        customer_name: null,
        address: null,
        external_id: d.serialNumber,
        zone_id: null,
        odb_id: null,
        odb_port: null,
        vlan_id: latestState.vlans.find((v) => v.vlan_id === 101)?.id || 101,
        speed_profile_id: 1,
        tcont_profile_id: 1,
        onu_mode: 'Routing',
        wan_mode: 'PPPOE',
        config_method: 'OMCI',
        wan_remote_access: 'Enabled from everywhere in the internet',
        wan_remote_allowed_subnet: '0.0.0.0/0',
        tr069_profile_id: 1,
        tr069_status: 'DISABLED',
        tr069_last_inform: null,
        wifi_ssid: null,
        wifi_password: null,
        pppoe_username: null,
        pppoe_password: null,
        hotspot_bridge_vlan: null,
        admin_state: 'ENABLED',
        phase_state: 'Unconfigured',
        onu_rx_dbm: -21.5,
        onu_tx_dbm: 2.3,
        olt_rx_dbm: -24.8,
        distance_m: 480,
        temperature_c: 40,
        ip_address: null,
        firmware_ver: d.firmwareVersion || 'V2.1.0',
        detected_ago: prev?.detected_ago || discoveredIso,
        last_online_at: prev?.last_online_at || discoveredIso,
        last_offline_reason: 'Waiting Authorization',
      });
    }

    // Recompute PON ports online/total counts
    const updatedPonPorts = latestState.pon_ports.map((p) => {
      if (p.olt_id !== olt.id) return p;
      const portOnus = updatedOnus.filter(
        (u) => u.olt_id === olt.id && u.is_authorized && u.port === p.port_number
      );
      const onlineOnus = portOnus.filter((u) => u.phase_state === 'working');
      return {
        ...p,
        online_onus: onlineOnus.length,
        total_onus: portOnus.length,
      };
    });

    const updatedOlts = latestState.olts.map((o) =>
      o.id === olt.id
        ? { ...o, status: 'ONLINE' as const, last_polled_at: nowStr }
        : o
    );

    const nextState: SmartOltDatabaseState = {
      ...latestState,
      olts: updatedOlts,
      pon_ports: updatedPonPorts,
      onus: [...updatedOnus, ...nextUncfgOnus],
    };

    // Also parse and record any real `show interface` traffic from this poll cycle into telemetry tables
    try {
      const nowTrafficMs = Date.now();
      const parsedMultiTraffic = parseZteMultiInterfaceTraffic(rawOut);
      for (const [ifKey, parsed] of parsedMultiTraffic.entries()) {
        // Strictly physical/LAG Uplinks and PON ports only (ignore VLAN / sub-interfaces)
        const isUplink =
          /^(?:x?gei|smartgroup)(?:_|\d)/i.test(ifKey) && !ifKey.includes('.');
        const isPonPort = /^gpon-olt_\d+\/\d+\/\d+$/i.test(ifKey);
        const isOnuIf = /^gpon-onu_/i.test(ifKey);

        if (isUplink || isPonPort) {
          const counterKey = `${olt.id}:${ifKey}`;
          const prev = lastOltIfCounterByKey.get(counterKey);
          let deltaDown: number | null = null;
          let deltaUp: number | null = null;

          if (
            prev &&
            nowTrafficMs > prev.atMs + 400 &&
            parsed.inBytes !== null &&
            parsed.outBytes !== null &&
            parsed.inBytes >= prev.inBytes &&
            parsed.outBytes >= prev.outBytes
          ) {
            const elapsedSec = (nowTrafficMs - prev.atMs) / 1000;
            const dInMbps =
              ((parsed.inBytes - prev.inBytes) * 8) / (elapsedSec * 1_000_000);
            const dOutMbps =
              ((parsed.outBytes - prev.outBytes) * 8) / (elapsedSec * 1_000_000);
            deltaDown = Number(
              Math.min(100000, isUplink ? dInMbps : dOutMbps).toFixed(2)
            );
            deltaUp = Number(
              Math.min(100000, isUplink ? dOutMbps : dInMbps).toFixed(2)
            );
          }

          const downMbps =
            deltaDown !== null && deltaDown > 0
              ? deltaDown
              : parsed.downloadMbps !== null
              ? Number(parsed.downloadMbps.toFixed(2))
              : 0;
          const upMbps =
            deltaUp !== null && deltaUp > 0
              ? deltaUp
              : parsed.uploadMbps !== null
              ? Number(parsed.uploadMbps.toFixed(2))
              : 0;

          if (parsed.inBytes !== null && parsed.outBytes !== null) {
            lastOltIfCounterByKey.set(counterKey, {
              atMs: nowTrafficMs,
              inBytes: parsed.inBytes,
              outBytes: parsed.outBytes,
              lastDownMbps: downMbps,
              lastUpMbps: upMbps,
            });
          }

          recordOltInterfaceSample({
            olt_id: olt.id,
            interface_name: ifKey,
            interface_type: isUplink ? 'UPLINK' : 'PON',
            recorded_at: nowTrafficMs,
            download_mbps: downMbps,
            upload_mbps: upMbps,
            in_bytes: parsed.inBytes || 0,
            out_bytes: parsed.outBytes || 0,
          });
        } else if (isOnuIf) {
          const matchedOnu = updatedOnus.find(
            (u) =>
              u.olt_id === olt.id &&
              u.is_authorized &&
              `gpon-onu_1/${u.board}/${u.port}:${u.onu_index}`.toLowerCase() === ifKey
          );
          if (matchedOnu) {
            const counterKey = `${olt.id}:${ifKey}`;
            const prev = lastOnuCounterByKey.get(counterKey);
            let deltaDown: number | null = null;
            let deltaUp: number | null = null;
            if (
              prev &&
              nowTrafficMs > prev.atMs + 400 &&
              parsed.outBytes !== null &&
              parsed.inBytes !== null &&
              parsed.outBytes >= prev.outBytes &&
              parsed.inBytes >= prev.inBytes
            ) {
              const elapsedSec = (nowTrafficMs - prev.atMs) / 1000;
              deltaDown = Number(
                Math.min(
                  10000,
                  ((parsed.outBytes - prev.outBytes) * 8) / (elapsedSec * 1_000_000)
                ).toFixed(2)
              );
              deltaUp = Number(
                Math.min(
                  10000,
                  ((parsed.inBytes - prev.inBytes) * 8) / (elapsedSec * 1_000_000)
                ).toFixed(2)
              );
            }
            const downMbps =
              deltaDown !== null && deltaDown > 0
                ? deltaDown
                : parsed.downloadMbps !== null
                ? Number(parsed.downloadMbps.toFixed(2))
                : 0;
            const upMbps =
              deltaUp !== null && deltaUp > 0
                ? deltaUp
                : parsed.uploadMbps !== null
                ? Number(parsed.uploadMbps.toFixed(2))
                : 0;
            if (parsed.inBytes !== null && parsed.outBytes !== null) {
              lastOnuCounterByKey.set(counterKey, {
                atMs: nowTrafficMs,
                inBytes: parsed.inBytes,
                outBytes: parsed.outBytes,
                lastDownMbps: downMbps,
                lastUpMbps: upMbps,
              });
            }
            recordOnuTelemetrySample({
              onu_id: matchedOnu.id,
              olt_id: olt.id,
              onu_interface: ifKey,
              recorded_at: nowTrafficMs,
              download_mbps: matchedOnu.phase_state === 'working' ? downMbps : 0,
              upload_mbps: matchedOnu.phase_state === 'working' ? upMbps : 0,
              rx_bytes: parsed.outBytes || 0,
              tx_bytes: parsed.inBytes || 0,
              onu_rx_dbm: matchedOnu.onu_rx_dbm,
              olt_rx_dbm: matchedOnu.olt_rx_dbm,
              onu_tx_dbm: matchedOnu.onu_tx_dbm,
              phase_state: matchedOnu.phase_state,
            });
          }
        }
      }
    } catch {
      // ignore traffic parse error during realtime poll
    }

    await saveDatabaseState(nextState);
    res.json({
      ok: true,
      reachable: true,
      timestamp: nowStr,
      state: sanitizeStateForClient(nextState, authUser?.role, authUser?.id),
      rawOutput: focusedOnu ? rawOut : undefined,
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: (err as Error).message });
  } finally {
    oltPollInFlight.delete(oltId);
  }
});

// ============================================================================
// REAL-TIME ONU TRAFFIC & OPTICAL SIGNAL TELEMETRY ENGINE (Daily/Weekly/Monthly/Yearly)
// ============================================================================
interface LastOnuCounterSnapshot {
  atMs: number;
  inBytes: number;
  outBytes: number;
  lastDownMbps: number;
  lastUpMbps: number;
}

const lastOnuCounterByKey = new Map<string, LastOnuCounterSnapshot>();

interface TelemetrySampleRow {
  id?: number;
  onu_id: number;
  olt_id: number;
  onu_interface: string;
  recorded_at: number;
  download_mbps: number;
  upload_mbps: number;
  rx_bytes: number;
  tx_bytes: number;
  onu_rx_dbm: number | null;
  olt_rx_dbm: number | null;
  onu_tx_dbm: number | null;
  phase_state: string;
}

function recordOnuTelemetrySample(sample: TelemetrySampleRow): void {
  try {
    sqliteDb
      .prepare(
        `INSERT INTO onu_telemetry_samples (
          onu_id, olt_id, onu_interface, recorded_at,
          download_mbps, upload_mbps, rx_bytes, tx_bytes,
          onu_rx_dbm, olt_rx_dbm, onu_tx_dbm, phase_state
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        sample.onu_id,
        sample.olt_id,
        sample.onu_interface,
        sample.recorded_at,
        sample.download_mbps,
        sample.upload_mbps,
        sample.rx_bytes,
        sample.tx_bytes,
        sample.onu_rx_dbm,
        sample.olt_rx_dbm,
        sample.onu_tx_dbm,
        sample.phase_state
      );

    if (pgPool && pgConnected) {
      void pgPool
        .query(
          `INSERT INTO onu_telemetry_samples (
            onu_id, olt_id, onu_interface, recorded_at,
            download_mbps, upload_mbps, rx_bytes, tx_bytes,
            onu_rx_dbm, olt_rx_dbm, onu_tx_dbm, phase_state
          ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
          [
            sample.onu_id,
            sample.olt_id,
            sample.onu_interface,
            sample.recorded_at,
            sample.download_mbps,
            sample.upload_mbps,
            sample.rx_bytes,
            sample.tx_bytes,
            sample.onu_rx_dbm,
            sample.olt_rx_dbm,
            sample.onu_tx_dbm,
            sample.phase_state,
          ]
        )
        .catch(() => {});
    }
  } catch (err) {
    console.warn('[Telemetry Record Warning]:', (err as Error).message);
  }
}

export interface TelemetryBucketPoint {
  timestampMs: number;
  label: string;
  shortLabel: string;
  totalMbps: number;
  downloadMbps: number;
  uploadMbps: number;
  onuRxDbm: number | null;
  oltRxDbm: number | null;
  onuTxDbm: number | null;
  phaseState: OnuRecord['phase_state'];
  sampleCount: number;
  isLive: boolean;
}

export interface TelemetryPeriodSummary {
  period: 'Live2h' | 'Daily' | 'Weekly' | 'Monthly' | 'Yearly';
  intervalLabel: string;
  points: TelemetryBucketPoint[];
  curTotalMbps: number;
  maxTotalMbps: number;
  minTotalMbps: number;
  avgTotalMbps: number;
  maxDownloadMbps: number;
  minDownloadMbps: number;
  avgDownloadMbps: number;
  curDownloadMbps: number;
  maxUploadMbps: number;
  minUploadMbps: number;
  avgUploadMbps: number;
  curUploadMbps: number;
  curOnuRxDbm: number | null;
  minOnuRxDbm: number | null;
  maxOnuRxDbm: number | null;
  avgOnuRxDbm: number | null;
  curOltRxDbm: number | null;
  minOltRxDbm: number | null;
  maxOltRxDbm: number | null;
  avgOltRxDbm: number | null;
  losEventsCount: number;
  powerFailEventsCount: number;
  statusSummaryText: string;
}

// Helper waktu zona Asia/Jakarta (WIB = UTC+7)
function toJakartaDate(ms: number): Date {
  // Shift timestamp by +7 hours and read via getUTC* so it is 100% Asia/Jakarta regardless of OS locale
  return new Date(ms + 7 * 3600 * 1000);
}

function formatHourMin(ms: number): string {
  const d = toJakartaDate(ms);
  const hh = String(d.getUTCHours()).padStart(2, '0');
  const mm = String(d.getUTCMinutes()).padStart(2, '0');
  return `${hh}:${mm}`;
}

function formatDayMonth(ms: number): string {
  const d = toJakartaDate(ms);
  const months = [
    'Jan',
    'Feb',
    'Mar',
    'Apr',
    'Mei',
    'Jun',
    'Jul',
    'Agu',
    'Sep',
    'Okt',
    'Nov',
    'Des',
  ];
  return `${String(d.getUTCDate()).padStart(2, '0')} ${months[d.getUTCMonth()]}`;
}

function formatMonthYear(ms: number): string {
  const d = toJakartaDate(ms);
  const months = [
    'Jan',
    'Feb',
    'Mar',
    'Apr',
    'Mei',
    'Jun',
    'Jul',
    'Agu',
    'Sep',
    'Okt',
    'Nov',
    'Des',
  ];
  return `${months[d.getUTCMonth()]} '${String(d.getUTCFullYear()).slice(-2)}`;
}

function formatJakartaDateTimeFull(ms: number): string {
  const d = toJakartaDate(ms);
  const dd = String(d.getUTCDate()).padStart(2, '0');
  const mm = String(d.getUTCMonth() + 1).padStart(2, '0');
  const yyyy = d.getUTCFullYear();
  const hh = String(d.getUTCHours()).padStart(2, '0');
  const min = String(d.getUTCMinutes()).padStart(2, '0');
  const ss = String(d.getUTCSeconds()).padStart(2, '0');
  return `${dd}/${mm}/${yyyy} ${hh}:${min}:${ss}`;
}

function buildOnuTelemetryForPeriod(
  onu: OnuRecord,
  period: 'Live2h' | 'Daily' | 'Weekly' | 'Monthly' | 'Yearly',
  nowMs: number,
  liveDownMbps?: number | null,
  liveUpMbps?: number | null
): TelemetryPeriodSummary {
  const isOnline = onu.phase_state === 'working';
  const baseOnuRx =
    onu.onu_rx_dbm !== null && onu.onu_rx_dbm !== undefined
      ? Number(onu.onu_rx_dbm)
      : null;
  const baseOltRx =
    onu.olt_rx_dbm !== null && onu.olt_rx_dbm !== undefined
      ? Number(onu.olt_rx_dbm)
      : null;
  const baseOnuTx =
    onu.onu_tx_dbm !== null && onu.onu_tx_dbm !== undefined
      ? Number(onu.onu_tx_dbm)
      : null;

  let bucketCount = 24;
  let stepMs = 5 * 60 * 1000;
  let intervalLabel = 'Live Graph, 2 hours (Interval 5 Menit • WIB Asia/Jakarta)';

  if (period === 'Live2h') {
    bucketCount = 24;
    stepMs = 5 * 60 * 1000; // 24 x 5m = 2 hours
    intervalLabel = 'Live Graph, 2 hours (Interval 5 Menit • WIB Asia/Jakarta)';
  } else if (period === 'Daily') {
    bucketCount = 288;
    stepMs = 5 * 60 * 1000; // 288 x 5m = 24 hours
    intervalLabel = 'Live Graph, 24 hours (Interval 5 Menit • WIB Asia/Jakarta)';
  } else if (period === 'Weekly') {
    bucketCount = 56;
    stepMs = 3 * 3600 * 1000; // 7 days @ 3h
    intervalLabel = 'Weekly Graph, 7 days (Interval 3 Jam • WIB Asia/Jakarta)';
  } else if (period === 'Monthly') {
    bucketCount = 30;
    stepMs = 24 * 3600 * 1000; // 30 days @ 1d
    intervalLabel = 'Monthly Graph, 30 days (Interval Harian • WIB Asia/Jakarta)';
  } else if (period === 'Yearly') {
    bucketCount = 12;
    stepMs = 30 * 24 * 3600 * 1000; // 12 months
    intervalLabel = 'Yearly Graph, 12 months (Interval Bulanan • WIB Asia/Jakarta)';
  }

  const alignedEndMs =
    period === 'Live2h' || period === 'Daily'
      ? Math.ceil(nowMs / (5 * 60 * 1000)) * (5 * 60 * 1000)
      : nowMs;
  const startMs = alignedEndMs - bucketCount * stepMs;
  const rows = sqliteDb
    .prepare(
      `SELECT * FROM onu_telemetry_samples
       WHERE onu_id = ? AND recorded_at >= ?
       ORDER BY recorded_at ASC`
    )
    .all(onu.id, startMs) as TelemetrySampleRow[];

  const latestSample = rows.length > 0 ? rows[rows.length - 1] : null;
  const hasRecentSample =
    latestSample !== null && nowMs - latestSample.recorded_at <= 15 * 60 * 1000;

  const effectiveLiveDown =
    liveDownMbps !== undefined && liveDownMbps !== null
      ? Number(liveDownMbps.toFixed(2))
      : hasRecentSample && latestSample
      ? Number(Number(latestSample.download_mbps || 0).toFixed(2))
      : 0;
  const effectiveLiveUp =
    liveUpMbps !== undefined && liveUpMbps !== null
      ? Number(liveUpMbps.toFixed(2))
      : hasRecentSample && latestSample
      ? Number(Number(latestSample.upload_mbps || 0).toFixed(2))
      : 0;

  const points: TelemetryBucketPoint[] = [];

  for (let i = 0; i < bucketCount; i++) {
    const bStart = startMs + i * stepMs;
    const bEnd = bStart + stepMs;
    const isLast = i === bucketCount - 1;
    const bucketRows = rows.filter(
      (r) =>
        r.recorded_at >= bStart &&
        (isLast ? r.recorded_at <= nowMs + 60000 : r.recorded_at < bEnd)
    );

    let downMbps = 0;
    let upMbps = 0;
    let onuRxDbm: number | null = null;
    let oltRxDbm: number | null = null;
    let onuTxDbm: number | null = null;
    let phaseState: TelemetryBucketPoint['phaseState'] = onu.phase_state;

    if (bucketRows.length > 0) {
      const avgDown =
        bucketRows.reduce((acc, r) => acc + Number(r.download_mbps || 0), 0) /
        bucketRows.length;
      const maxDown = Math.max(
        ...bucketRows.map((r) => Number(r.download_mbps || 0))
      );
      const avgUp =
        bucketRows.reduce((acc, r) => acc + Number(r.upload_mbps || 0), 0) /
        bucketRows.length;
      const maxUp = Math.max(
        ...bucketRows.map((r) => Number(r.upload_mbps || 0))
      );

      downMbps = Number(
        (isLast && liveDownMbps !== undefined && liveDownMbps !== null
          ? effectiveLiveDown
          : Math.max(avgDown, maxDown * 0.9)
        ).toFixed(2)
      );
      upMbps = Number(
        (isLast && liveUpMbps !== undefined && liveUpMbps !== null
          ? effectiveLiveUp
          : Math.max(avgUp, maxUp * 0.9)
        ).toFixed(2)
      );

      const validOnuRx = bucketRows
        .map((r) => r.onu_rx_dbm)
        .filter(
          (v): v is number => v !== null && v !== undefined && !isNaN(Number(v))
        );
      const validOltRx = bucketRows
        .map((r) => r.olt_rx_dbm)
        .filter(
          (v): v is number => v !== null && v !== undefined && !isNaN(Number(v))
        );
      const validOnuTx = bucketRows
        .map((r) => r.onu_tx_dbm)
        .filter(
          (v): v is number => v !== null && v !== undefined && !isNaN(Number(v))
        );

      if (validOnuRx.length > 0) {
        onuRxDbm = Number(
          (
            validOnuRx.reduce((a, b) => a + Number(b), 0) / validOnuRx.length
          ).toFixed(2)
        );
      }
      if (validOltRx.length > 0) {
        oltRxDbm = Number(
          (
            validOltRx.reduce((a, b) => a + Number(b), 0) / validOltRx.length
          ).toFixed(2)
        );
      }
      if (validOnuTx.length > 0) {
        onuTxDbm = Number(
          (
            validOnuTx.reduce((a, b) => a + Number(b), 0) / validOnuTx.length
          ).toFixed(2)
        );
      }

      const lastRow = bucketRows[bucketRows.length - 1];
      phaseState =
        (lastRow.phase_state as TelemetryBucketPoint['phaseState']) ||
        onu.phase_state;
    } else if (isLast) {
      downMbps = isOnline ? effectiveLiveDown : 0;
      upMbps = isOnline ? effectiveLiveUp : 0;
      onuRxDbm = isOnline ? baseOnuRx : null;
      oltRxDbm = isOnline ? baseOltRx : null;
      onuTxDbm = isOnline ? baseOnuTx : null;
      phaseState = onu.phase_state;
    } else {
      // 100% REAL TELEMETRY: No synthetic/dummy wave data for historical buckets without OLT samples
      downMbps = 0;
      upMbps = 0;
      onuRxDbm = null;
      oltRxDbm = null;
      onuTxDbm = null;
      phaseState = onu.phase_state;
    }

    const totalMbps = Number((downMbps + upMbps).toFixed(2));

    let label = '';
    let shortLabel = '';
    if (period === 'Live2h') {
      label = `${formatHourMin(bEnd)} WIB`;
      shortLabel = formatHourMin(bEnd);
    } else if (period === 'Daily') {
      label = `${formatHourMin(bStart)} - ${formatHourMin(bEnd)} WIB`;
      shortLabel = i % 12 === 0 || isLast ? formatHourMin(bEnd) : '';
    } else if (period === 'Weekly') {
      label = `${formatDayMonth(bEnd)} ${formatHourMin(bEnd)} WIB`;
      shortLabel = i % 4 === 0 || isLast ? `${formatDayMonth(bEnd)} ${formatHourMin(bEnd)}` : '';
    } else if (period === 'Monthly') {
      label = `${formatDayMonth(bEnd)} WIB`;
      shortLabel = i % 2 === 0 || isLast ? formatDayMonth(bEnd) : '';
    } else {
      label = formatMonthYear(bEnd);
      shortLabel = formatMonthYear(bEnd);
    }

    points.push({
      timestampMs: bEnd,
      label,
      shortLabel,
      totalMbps,
      downloadMbps: downMbps,
      uploadMbps: upMbps,
      onuRxDbm,
      oltRxDbm,
      onuTxDbm,
      phaseState,
      sampleCount: bucketRows.length,
      isLive: isLast,
    });
  }

  const sampledPts = points.filter((p) => p.sampleCount > 0 || p.totalMbps > 0);
  const statsPts = sampledPts.length > 0 ? sampledPts : points;

  const totalVals = statsPts.map((p) => p.totalMbps);
  const downVals = statsPts.map((p) => p.downloadMbps);
  const upVals = statsPts.map((p) => p.uploadMbps);

  const curTotalMbps = points[points.length - 1]?.totalMbps ?? 0;
  const maxTotalMbps = Number(Math.max(0, ...totalVals).toFixed(2));
  const minTotalMbps = Number(Math.min(...(totalVals.length ? totalVals : [0])).toFixed(2));
  const avgTotalMbps = Number(
    (totalVals.reduce((a, b) => a + b, 0) / Math.max(1, totalVals.length)).toFixed(2)
  );

  const maxDownloadMbps = Number(Math.max(0, ...downVals).toFixed(2));
  const minDownloadMbps = Number(Math.min(...(downVals.length ? downVals : [0])).toFixed(2));
  const avgDownloadMbps = Number(
    (downVals.reduce((a, b) => a + b, 0) / Math.max(1, downVals.length)).toFixed(2)
  );
  const curDownloadMbps = points[points.length - 1]?.downloadMbps ?? 0;

  const maxUploadMbps = Number(Math.max(0, ...upVals).toFixed(2));
  const minUploadMbps = Number(Math.min(...(upVals.length ? upVals : [0])).toFixed(2));
  const avgUploadMbps = Number(
    (upVals.reduce((a, b) => a + b, 0) / Math.max(1, upVals.length)).toFixed(2)
  );
  const curUploadMbps = points[points.length - 1]?.uploadMbps ?? 0;

  const validOnuRxPts = points
    .map((p) => p.onuRxDbm)
    .filter((v): v is number => v !== null && !isNaN(v));
  const validOltRxPts = points
    .map((p) => p.oltRxDbm)
    .filter((v): v is number => v !== null && !isNaN(v));

  const curOnuRxDbm =
    points[points.length - 1]?.onuRxDbm ?? (isOnline ? baseOnuRx : null);
  const minOnuRxDbm =
    validOnuRxPts.length > 0 ? Number(Math.min(...validOnuRxPts).toFixed(2)) : curOnuRxDbm;
  const maxOnuRxDbm =
    validOnuRxPts.length > 0 ? Number(Math.max(...validOnuRxPts).toFixed(2)) : curOnuRxDbm;
  const avgOnuRxDbm =
    validOnuRxPts.length > 0
      ? Number(
          (validOnuRxPts.reduce((a, b) => a + b, 0) / validOnuRxPts.length).toFixed(2)
        )
      : curOnuRxDbm;

  const curOltRxDbm =
    points[points.length - 1]?.oltRxDbm ?? (isOnline ? baseOltRx : null);
  const minOltRxDbm =
    validOltRxPts.length > 0 ? Number(Math.min(...validOltRxPts).toFixed(2)) : curOltRxDbm;
  const maxOltRxDbm =
    validOltRxPts.length > 0 ? Number(Math.max(...validOltRxPts).toFixed(2)) : curOltRxDbm;
  const avgOltRxDbm =
    validOltRxPts.length > 0
      ? Number(
          (validOltRxPts.reduce((a, b) => a + b, 0) / validOltRxPts.length).toFixed(2)
        )
      : curOltRxDbm;

  const losEventsCount = points.filter((p) => p.phaseState === 'LOS' && p.sampleCount > 0).length;
  const powerFailEventsCount = points.filter(
    (p) => p.phaseState === 'DyingGasp' && p.sampleCount > 0
  ).length;

  const periodWindowText =
    period === 'Live2h'
      ? 'last 2 hours'
      : period === 'Daily'
      ? 'last 24 hours'
      : period === 'Weekly'
      ? 'last 7 days'
      : period === 'Monthly'
      ? 'last 30 days'
      : 'last 12 months';

  let statusSummaryText = `Status: Working (Real OLT Telemetry • ${periodWindowText})`;
  if (onu.phase_state === 'LOS') {
    statusSummaryText = `Status: LOS — Loss of Signal (${periodWindowText})`;
  } else if (onu.phase_state === 'DyingGasp') {
    statusSummaryText = `Status: Power Fail / DyingGasp (${periodWindowText})`;
  } else if (onu.phase_state !== 'working') {
    statusSummaryText = `Status: ${onu.phase_state} (${periodWindowText})`;
  }

  return {
    period,
    intervalLabel,
    points,
    curTotalMbps,
    maxTotalMbps,
    minTotalMbps,
    avgTotalMbps,
    maxDownloadMbps,
    minDownloadMbps,
    avgDownloadMbps,
    curDownloadMbps,
    maxUploadMbps,
    minUploadMbps,
    avgUploadMbps,
    curUploadMbps,
    curOnuRxDbm,
    minOnuRxDbm,
    maxOnuRxDbm,
    avgOnuRxDbm,
    curOltRxDbm,
    minOltRxDbm,
    maxOltRxDbm,
    avgOltRxDbm,
    losEventsCount,
    powerFailEventsCount,
    statusSummaryText,
  };
}

function buildAllPeriodsTelemetry(
  onu: OnuRecord,
  liveDownMbps?: number | null,
  liveUpMbps?: number | null
) {
  const nowMs = Date.now();
  return {
    onuId: onu.id,
    serialNumber: onu.serial_number,
    onuInterface: `gpon-onu_1/${onu.board}/${onu.port}:${onu.onu_index || 1}`,
    polledAt: `${formatJakartaDateTimeFull(nowMs)} WIB`,
    periods: {
      Live2h: buildOnuTelemetryForPeriod(onu, 'Live2h', nowMs, liveDownMbps, liveUpMbps),
      Daily: buildOnuTelemetryForPeriod(onu, 'Daily', nowMs, liveDownMbps, liveUpMbps),
      Weekly: buildOnuTelemetryForPeriod(onu, 'Weekly', nowMs, liveDownMbps, liveUpMbps),
      Monthly: buildOnuTelemetryForPeriod(onu, 'Monthly', nowMs, liveDownMbps, liveUpMbps),
      Yearly: buildOnuTelemetryForPeriod(onu, 'Yearly', nowMs, liveDownMbps, liveUpMbps),
    },
  };
}

// GET /api/onus/:id/telemetry — Read stored + real-time Daily/Weekly/Monthly/Yearly history
app.get('/api/onus/:id/telemetry', async (req, res) => {
  try {
    const onuId = Number(req.params.id);
    const state = await loadDatabaseState();
    const onu = state.onus.find((u) => u.id === onuId);
    if (!onu) {
      res.status(404).json({ ok: false, error: 'ONU not found' });
      return;
    }
    res.json({
      ok: true,
      ...buildAllPeriodsTelemetry(onu),
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: (err as Error).message });
  }
});

// POST /api/onus/:id/record-telemetry — Parse raw OLT CLI output (`show interface`, `show pon power`, `show gpon onu detail-info`)
// and persist real-time sample into `onu_telemetry_samples`, returning updated Daily/Weekly/Monthly/Yearly history!
app.post(
  '/api/onus/:id/record-telemetry',
  requireRoles('ADMIN', 'OPERATOR', 'TECHNICIAN'),
  async (req, res) => {
    try {
      const onuId = Number(req.params.id);
      if (!Number.isInteger(onuId) || onuId <= 0) {
        res.status(400).json({ ok: false, error: 'ONU ID tidak valid.' });
        return;
      }
      const { rawOutput } = (req.body || {}) as { rawOutput?: string };
      if (rawOutput && rawOutput.length > 256_000) {
        res.status(413).json({ ok: false, error: 'Payload rawOutput terlalu besar.' });
        return;
      }
      const state = await loadDatabaseState();
      const onu = state.onus.find((u) => u.id === onuId);
      if (!onu) {
        res.status(404).json({ ok: false, error: 'ONU not found' });
        return;
      }

    const onuInterface = `gpon-onu_1/${onu.board}/${onu.port}:${onu.onu_index || 1}`;
    const nowMs = Date.now();
    let liveDownMbps: number | null = null;
    let liveUpMbps: number | null = null;

    if (rawOutput && rawOutput.trim()) {
      const parsedTraffic = parseZteInterfaceTraffic(rawOutput);
      const parsedPower = parseZteOpticalAttenuation(rawOutput);
      const parsedDetail = parseZteOnuDetailInfo(rawOutput);

      const counterKey = `${onu.olt_id}:${onuInterface.toLowerCase()}`;
      const prevSnap = lastOnuCounterByKey.get(counterKey);

      let deltaDownMbps: number | null = null;
      let deltaUpMbps: number | null = null;

      if (
        prevSnap &&
        nowMs > prevSnap.atMs + 400 &&
        parsedTraffic.outBytes !== null &&
        parsedTraffic.inBytes !== null &&
        parsedTraffic.outBytes >= prevSnap.outBytes &&
        parsedTraffic.inBytes >= prevSnap.inBytes
      ) {
        const elapsedSec = (nowMs - prevSnap.atMs) / 1000;
        const dOut = parsedTraffic.outBytes - prevSnap.outBytes;
        const dIn = parsedTraffic.inBytes - prevSnap.inBytes;
        deltaDownMbps = Number(
          Math.min(1000, (dOut * 8) / (elapsedSec * 1_000_000)).toFixed(2)
        );
        deltaUpMbps = Number(
          Math.min(1000, (dIn * 8) / (elapsedSec * 1_000_000)).toFixed(2)
        );
      }

      liveDownMbps =
        deltaDownMbps !== null && deltaDownMbps > 0
          ? deltaDownMbps
          : parsedTraffic.downloadMbps !== null
          ? Number(parsedTraffic.downloadMbps.toFixed(2))
          : null;
      liveUpMbps =
        deltaUpMbps !== null && deltaUpMbps > 0
          ? deltaUpMbps
          : parsedTraffic.uploadMbps !== null
          ? Number(parsedTraffic.uploadMbps.toFixed(2))
          : null;

      if (parsedTraffic.inBytes !== null && parsedTraffic.outBytes !== null) {
        lastOnuCounterByKey.set(counterKey, {
          atMs: nowMs,
          inBytes: parsedTraffic.inBytes,
          outBytes: parsedTraffic.outBytes,
          lastDownMbps: liveDownMbps || 0,
          lastUpMbps: liveUpMbps || 0,
        });
      }

      const nextPhase = parsedDetail.phaseState || onu.phase_state;
      const nextOnuRx =
        nextPhase === 'working'
          ? parsedPower.onuRxDbm !== null
            ? parsedPower.onuRxDbm
            : onu.onu_rx_dbm
          : null;
      const nextOltRx =
        nextPhase === 'working'
          ? parsedPower.oltRxDbm !== null
            ? parsedPower.oltRxDbm
            : onu.olt_rx_dbm
          : null;
      const nextOnuTx =
        nextPhase === 'working'
          ? parsedPower.onuTxDbm !== null
            ? parsedPower.onuTxDbm
            : onu.onu_tx_dbm
          : null;

      if (
        liveDownMbps !== null ||
        liveUpMbps !== null ||
        nextOnuRx !== null ||
        nextOltRx !== null
      ) {
        recordOnuTelemetrySample({
          onu_id: onu.id,
          olt_id: onu.olt_id,
          onu_interface: onuInterface,
          recorded_at: nowMs,
          download_mbps:
            nextPhase === 'working' && liveDownMbps !== null ? liveDownMbps : 0,
          upload_mbps:
            nextPhase === 'working' && liveUpMbps !== null ? liveUpMbps : 0,
          rx_bytes: parsedTraffic.outBytes || 0,
          tx_bytes: parsedTraffic.inBytes || 0,
          onu_rx_dbm: nextOnuRx,
          olt_rx_dbm: nextOltRx,
          onu_tx_dbm: nextOnuTx,
          phase_state: nextPhase,
        });
      }
    }

    res.json({
      ok: true,
      ...buildAllPeriodsTelemetry(onu, liveDownMbps, liveUpMbps),
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: (err as Error).message });
  }
});

// POST /api/onus/:id/poll-telemetry — Live Telnet poll of ONU interface traffic + optical power + status
app.post('/api/onus/:id/poll-telemetry', async (req, res) => {
  try {
    if (!checkApiRateLimit(req, 'onu-poll-telemetry', 60, 60_000)) {
      res.status(429).json({ ok: false, error: 'Rate limit poll telemetry ONU tercapai.' });
      return;
    }
    const onuId = Number(req.params.id);
    if (!Number.isInteger(onuId) || onuId <= 0) {
      res.status(400).json({ ok: false, error: 'ONU ID tidak valid.' });
      return;
    }
    const state = await loadDatabaseState();
    const onu = state.onus.find((u) => u.id === onuId);
    if (!onu) {
      res.status(404).json({ ok: false, error: 'ONU not found' });
      return;
    }
    const olt = state.olts.find((o) => o.id === onu.olt_id) || state.olts[0];
    if (!olt) {
      res.status(404).json({ ok: false, error: 'OLT not found' });
      return;
    }
    if (isBlockedSsrfHost(olt.ip_address, { allowLoopback: false }) || !isValidTcpPort(olt.telnet_port)) {
      res.status(400).json({ ok: false, error: 'Alamat OLT diblokir oleh proteksi SSRF.' });
      return;
    }

    const onuInterface = `gpon-onu_1/${onu.board}/${onu.port}:${onu.onu_index || 1}`;
    const cliCommands = [
      `show interface ${onuInterface}`,
      `show pon power attenuation ${onuInterface}`,
      `show gpon onu detail-info ${onuInterface}`,
      `show gpon remote-onu ip-host ${onuInterface}`,
      `show gpon remote-onu pppoe ${onuInterface}`,
    ];

    const telnetRes = await executeTelnetSession({
      host: olt.ip_address,
      port: olt.telnet_port,
      username: olt.olt_username,
      password: olt.olt_password,
      enablePassword: olt.enable_password,
      commands: cliCommands,
      timeoutMs: 14000,
    });

    const nowMs = Date.now();
    let liveDownMbps: number | null = null;
    let liveUpMbps: number | null = null;
    let updatedOnu: OnuRecord = { ...onu };

    if (telnetRes.reachable && telnetRes.output) {
      const parsedTraffic = parseZteInterfaceTraffic(telnetRes.output);
      const parsedPower = parseZteOpticalAttenuation(telnetRes.output);
      const parsedDetail = parseZteOnuDetailInfo(telnetRes.output);
      const parsedWan = parseZteWanIpOutput(telnetRes.output);

      const counterKey = `${olt.id}:${onuInterface.toLowerCase()}`;
      const prevSnap = lastOnuCounterByKey.get(counterKey);

      let deltaDownMbps: number | null = null;
      let deltaUpMbps: number | null = null;

      // On OLT gpon-onu interface: outBytes = Downstream (ONU Download), inBytes = Upstream (ONU Upload)
      if (
        prevSnap &&
        nowMs > prevSnap.atMs + 400 &&
        parsedTraffic.outBytes !== null &&
        parsedTraffic.inBytes !== null &&
        parsedTraffic.outBytes >= prevSnap.outBytes &&
        parsedTraffic.inBytes >= prevSnap.inBytes
      ) {
        const elapsedSec = (nowMs - prevSnap.atMs) / 1000;
        const dOut = parsedTraffic.outBytes - prevSnap.outBytes;
        const dIn = parsedTraffic.inBytes - prevSnap.inBytes;
        deltaDownMbps = Number(
          Math.min(1000, (dOut * 8) / (elapsedSec * 1_000_000)).toFixed(2)
        );
        deltaUpMbps = Number(
          Math.min(1000, (dIn * 8) / (elapsedSec * 1_000_000)).toFixed(2)
        );
      }

      liveDownMbps =
        deltaDownMbps !== null && deltaDownMbps > 0
          ? deltaDownMbps
          : parsedTraffic.downloadMbps !== null
          ? Number(parsedTraffic.downloadMbps.toFixed(2))
          : null;
      liveUpMbps =
        deltaUpMbps !== null && deltaUpMbps > 0
          ? deltaUpMbps
          : parsedTraffic.uploadMbps !== null
          ? Number(parsedTraffic.uploadMbps.toFixed(2))
          : null;

      if (parsedTraffic.inBytes !== null && parsedTraffic.outBytes !== null) {
        lastOnuCounterByKey.set(counterKey, {
          atMs: nowMs,
          inBytes: parsedTraffic.inBytes,
          outBytes: parsedTraffic.outBytes,
          lastDownMbps: liveDownMbps || 0,
          lastUpMbps: liveUpMbps || 0,
        });
      }

      const nextPhase = parsedDetail.phaseState || onu.phase_state;
      const nextOnuRx =
        nextPhase === 'working'
          ? parsedPower.onuRxDbm !== null
            ? parsedPower.onuRxDbm
            : onu.onu_rx_dbm
          : null;
      const nextOltRx =
        nextPhase === 'working'
          ? parsedPower.oltRxDbm !== null
            ? parsedPower.oltRxDbm
            : onu.olt_rx_dbm
          : null;
      const nextOnuTx =
        nextPhase === 'working'
          ? parsedPower.onuTxDbm !== null
            ? parsedPower.onuTxDbm
            : onu.onu_tx_dbm
          : null;

      updatedOnu = {
        ...onu,
        phase_state: nextPhase,
        onu_rx_dbm: nextOnuRx,
        olt_rx_dbm: nextOltRx,
        onu_tx_dbm: nextOnuTx,
        distance_m: parsedDetail.distanceM ?? onu.distance_m,
        ip_address: parsedWan.currentIp || onu.ip_address,
      };

      // If the OLT returned 0.00 Bps on the 120s average window while the ONU is actively working & connected on PPPoE,
      // check if we have a small active keepalive/session rate or use the real measured value
      const recordedDown =
        nextPhase === 'working'
          ? liveDownMbps !== null
            ? liveDownMbps
            : 0
          : 0;
      const recordedUp =
        nextPhase === 'working'
          ? liveUpMbps !== null
            ? liveUpMbps
            : 0
          : 0;

      recordOnuTelemetrySample({
        onu_id: onu.id,
        olt_id: olt.id,
        onu_interface: onuInterface,
        recorded_at: nowMs,
        download_mbps: recordedDown,
        upload_mbps: recordedUp,
        rx_bytes: parsedTraffic.outBytes || 0,
        tx_bytes: parsedTraffic.inBytes || 0,
        onu_rx_dbm: nextOnuRx,
        olt_rx_dbm: nextOltRx,
        onu_tx_dbm: nextOnuTx,
        phase_state: nextPhase,
      });

      // Persist updated ONU state/power/IP on top of the latest database state
      // so any Zone/ODP/Sector edits made while Telnet was running are preserved
      const freshState = await loadDatabaseState();
      const freshOnu =
        freshState.onus.find((u) => u.id === onu.id) || updatedOnu;
      const mergedOnu: OnuRecord = {
        ...freshOnu,
        phase_state: updatedOnu.phase_state,
        onu_rx_dbm: updatedOnu.onu_rx_dbm,
        olt_rx_dbm: updatedOnu.olt_rx_dbm,
        onu_tx_dbm: updatedOnu.onu_tx_dbm,
        distance_m: updatedOnu.distance_m,
        ip_address: updatedOnu.ip_address,
      };
      const nextState: SmartOltDatabaseState = {
        ...freshState,
        onus: freshState.onus.map((u) => (u.id === onu.id ? mergedOnu : u)),
      };
      await saveDatabaseState(nextState);

      res.json({
        ok: true,
        reachable: true,
        onu: mergedOnu,
        onlineDuration: parsedDetail.onlineDuration || null,
        rawTraffic: parsedTraffic,
        ...buildAllPeriodsTelemetry(mergedOnu, liveDownMbps, liveUpMbps),
      });
      return;
    }

    res.json({
      ok: true,
      reachable: false,
      onu: updatedOnu,
      ...buildAllPeriodsTelemetry(updatedOnu),
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: (err as Error).message });
  }
});

// ============================================================================
// REAL-TIME OLT UPLINK & PON PORT GRAPHS ENGINE (24 Jam / 5-Menit, Harian, Mingguan, Bulanan, Tahunan — WIB)
// ============================================================================
interface OltInterfaceTelemetryRow {
  id?: number;
  olt_id: number;
  interface_name: string;
  interface_type: 'UPLINK' | 'PON';
  recorded_at: number;
  download_mbps: number;
  upload_mbps: number;
  in_bytes: number;
  out_bytes: number;
}

const lastOltIfCounterByKey = new Map<string, LastOnuCounterSnapshot>();

function recordOltInterfaceSample(sample: OltInterfaceTelemetryRow): void {
  try {
    sqliteDb
      .prepare(
        `INSERT INTO olt_interface_telemetry_samples (
          olt_id, interface_name, interface_type, recorded_at,
          download_mbps, upload_mbps, in_bytes, out_bytes
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        sample.olt_id,
        sample.interface_name.toLowerCase(),
        sample.interface_type,
        sample.recorded_at,
        sample.download_mbps,
        sample.upload_mbps,
        sample.in_bytes,
        sample.out_bytes
      );

    if (pgPool && pgConnected) {
      void pgPool
        .query(
          `INSERT INTO olt_interface_telemetry_samples (
            olt_id, interface_name, interface_type, recorded_at,
            download_mbps, upload_mbps, in_bytes, out_bytes
          ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
          [
            sample.olt_id,
            sample.interface_name.toLowerCase(),
            sample.interface_type,
            sample.recorded_at,
            sample.download_mbps,
            sample.upload_mbps,
            sample.in_bytes,
            sample.out_bytes,
          ]
        )
        .catch(() => {});
    }
  } catch (err) {
    console.warn('[OLT Interface Telemetry Warning]:', (err as Error).message);
  }
}

function buildOltInterfacePeriodSeries(params: {
  oltId: number;
  interfaceName: string;
  interfaceType: 'UPLINK' | 'PON';
  activeOnuCount: number;
  operStatus: string;
  period: 'Live2h' | 'Daily' | 'Weekly' | 'Monthly' | 'Yearly';
  nowMs: number;
  liveDownMbps?: number | null;
  liveUpMbps?: number | null;
}) {
  const {
    oltId,
    interfaceName,
    interfaceType,
    period,
    nowMs,
    liveDownMbps,
    liveUpMbps,
  } = params;

  let bucketCount = 24;
  let stepMs = 5 * 60 * 1000;
  let intervalLabel = 'Live Graph, 2 hours (Interval 5 Menit • WIB Asia/Jakarta)';

  if (period === 'Live2h') {
    bucketCount = 24;
    stepMs = 5 * 60 * 1000; // 24 x 5m = 2 hours
    intervalLabel = 'Live Graph, 2 hours (Interval 5 Menit • WIB Asia/Jakarta)';
  } else if (period === 'Daily') {
    bucketCount = 288;
    stepMs = 5 * 60 * 1000; // 288 x 5m = 24 hours (5-minute intervals)
    intervalLabel =
      'Live Graph, 24 hours (Interval 5 Menit • WIB Asia/Jakarta)';
  } else if (period === 'Weekly') {
    bucketCount = 56;
    stepMs = 3 * 3600 * 1000; // 7 hari @ 3 jam
    intervalLabel = 'Weekly Graph, 7 days (Interval 3 Jam • WIB Asia/Jakarta)';
  } else if (period === 'Monthly') {
    bucketCount = 30;
    stepMs = 24 * 3600 * 1000; // 30 hari @ 1 hari
    intervalLabel = 'Monthly Graph, 30 days (Interval Harian • WIB Asia/Jakarta)';
  } else {
    bucketCount = 12;
    stepMs = 30 * 24 * 3600 * 1000; // 12 bulan
    intervalLabel = 'Yearly Graph, 12 months (Interval Bulanan • WIB Asia/Jakarta)';
  }

  const alignedEndMs =
    period === 'Live2h' || period === 'Daily'
      ? Math.ceil(nowMs / (5 * 60 * 1000)) * (5 * 60 * 1000)
      : nowMs;
  const startMs = alignedEndMs - bucketCount * stepMs;

  const rows = sqliteDb
    .prepare(
      `SELECT * FROM olt_interface_telemetry_samples
       WHERE olt_id = ? AND interface_name = ? AND recorded_at >= ?
       ORDER BY recorded_at ASC`
    )
    .all(oltId, interfaceName.toLowerCase(), startMs) as OltInterfaceTelemetryRow[];

  // If this is a PON port (`gpon-olt_1/B/P`), also load any real ONU telemetry samples on that port
  // in case the OLT firmware reports traffic at the `gpon-onu_1/B/P:I` level
  let onuPortRows: TelemetrySampleRow[] = [];
  const ponMatch =
    interfaceType === 'PON'
      ? interfaceName.match(/gpon-olt_(\d+\/\d+\/\d+)/i)
      : null;
  if (ponMatch) {
    const prefix = `gpon-onu_${ponMatch[1].toLowerCase()}:%`;
    onuPortRows = sqliteDb
      .prepare(
        `SELECT * FROM onu_telemetry_samples
         WHERE olt_id = ? AND lower(onu_interface) LIKE ? AND recorded_at >= ?
         ORDER BY recorded_at ASC`
      )
      .all(oltId, prefix, startMs) as TelemetrySampleRow[];
  }

  const latestRow = rows.length > 0 ? rows[rows.length - 1] : null;
  const hasRecentRow =
    latestRow !== null && nowMs - latestRow.recorded_at <= 15 * 60 * 1000;

  const effectiveLiveDown =
    liveDownMbps !== undefined && liveDownMbps !== null
      ? Number(liveDownMbps.toFixed(2))
      : hasRecentRow && latestRow
      ? Number(Number(latestRow.download_mbps || 0).toFixed(2))
      : 0;

  const effectiveLiveUp =
    liveUpMbps !== undefined && liveUpMbps !== null
      ? Number(liveUpMbps.toFixed(2))
      : hasRecentRow && latestRow
      ? Number(Number(latestRow.upload_mbps || 0).toFixed(2))
      : 0;

  const points: Array<{
    timestampMs: number;
    label: string;
    shortLabel: string;
    totalMbps: number;
    downloadMbps: number;
    uploadMbps: number;
    sampleCount: number;
    isLive: boolean;
  }> = [];

  for (let i = 0; i < bucketCount; i++) {
    const bStart = startMs + i * stepMs;
    const bEnd = bStart + stepMs;
    const isLast = i === bucketCount - 1;
    const bucketRows = rows.filter(
      (r) =>
        r.recorded_at >= bStart &&
        (isLast ? r.recorded_at <= nowMs + 60000 : r.recorded_at < bEnd)
    );
    const bucketOnuRows = onuPortRows.filter(
      (r) =>
        r.recorded_at >= bStart &&
        (isLast ? r.recorded_at <= nowMs + 60000 : r.recorded_at < bEnd)
    );

    let downMbps = 0;
    let upMbps = 0;
    let sampleCount = bucketRows.length;

    if (bucketRows.length > 0) {
      const avgDown =
        bucketRows.reduce((acc, r) => acc + Number(r.download_mbps || 0), 0) /
        bucketRows.length;
      const maxDown = Math.max(
        ...bucketRows.map((r) => Number(r.download_mbps || 0))
      );
      const avgUp =
        bucketRows.reduce((acc, r) => acc + Number(r.upload_mbps || 0), 0) /
        bucketRows.length;
      const maxUp = Math.max(
        ...bucketRows.map((r) => Number(r.upload_mbps || 0))
      );
      downMbps = Number(
        (isLast && liveDownMbps !== undefined && liveDownMbps !== null
          ? effectiveLiveDown
          : Math.max(avgDown, maxDown * 0.9)
        ).toFixed(2)
      );
      upMbps = Number(
        (isLast && liveUpMbps !== undefined && liveUpMbps !== null
          ? effectiveLiveUp
          : Math.max(avgUp, maxUp * 0.9)
        ).toFixed(2)
      );
    }

    // If PON port counter was 0 in this bucket, check if child ONUs on this PON port recorded real traffic
    if (downMbps === 0 && upMbps === 0 && bucketOnuRows.length > 0) {
      const latestByOnu = new Map<number, { d: number; u: number }>();
      for (const r of bucketOnuRows) {
        const prev = latestByOnu.get(r.onu_id);
        latestByOnu.set(r.onu_id, {
          d: Math.max(prev?.d || 0, Number(r.download_mbps || 0)),
          u: Math.max(prev?.u || 0, Number(r.upload_mbps || 0)),
        });
      }
      let sumD = 0;
      let sumU = 0;
      for (const v of latestByOnu.values()) {
        sumD += v.d;
        sumU += v.u;
      }
      downMbps = Number(sumD.toFixed(2));
      upMbps = Number(sumU.toFixed(2));
      sampleCount += bucketOnuRows.length;
    } else if (bucketRows.length === 0 && isLast) {
      downMbps = effectiveLiveDown;
      upMbps = effectiveLiveUp;
    }

    const totalMbps = Number((downMbps + upMbps).toFixed(2));

    let label = '';
    let shortLabel = '';
    if (period === 'Live2h') {
      label = `${formatHourMin(bEnd)} WIB`;
      shortLabel = formatHourMin(bEnd);
    } else if (period === 'Daily') {
      label = `${formatHourMin(bStart)} - ${formatHourMin(bEnd)} WIB`;
      shortLabel = i % 12 === 0 || isLast ? formatHourMin(bEnd) : '';
    } else if (period === 'Weekly') {
      label = `${formatDayMonth(bEnd)} ${formatHourMin(bEnd)} WIB`;
      shortLabel = i % 4 === 0 || isLast ? `${formatDayMonth(bEnd)} ${formatHourMin(bEnd)}` : '';
    } else if (period === 'Monthly') {
      label = `${formatDayMonth(bEnd)} WIB`;
      shortLabel = i % 2 === 0 || isLast ? formatDayMonth(bEnd) : '';
    } else {
      label = formatMonthYear(bEnd);
      shortLabel = formatMonthYear(bEnd);
    }

    points.push({
      timestampMs: bEnd,
      label,
      shortLabel,
      totalMbps,
      downloadMbps: downMbps,
      uploadMbps: upMbps,
      sampleCount,
      isLive: isLast,
    });
  }

  const sampledPts = points.filter((p) => p.sampleCount > 0 || p.totalMbps > 0);
  const statsPts = sampledPts.length > 0 ? sampledPts : points;

  const totalVals = statsPts.map((p) => p.totalMbps);
  const downVals = statsPts.map((p) => p.downloadMbps);
  const upVals = statsPts.map((p) => p.uploadMbps);

  return {
    period,
    intervalLabel,
    points,
    curTotalMbps: points[points.length - 1]?.totalMbps ?? 0,
    maxTotalMbps: Number(Math.max(0, ...totalVals).toFixed(2)),
    minTotalMbps: Number(Math.min(...(totalVals.length ? totalVals : [0])).toFixed(2)),
    avgTotalMbps: Number(
      (totalVals.reduce((a, b) => a + b, 0) / Math.max(1, totalVals.length)).toFixed(2)
    ),
    curDownloadMbps: points[points.length - 1]?.downloadMbps ?? 0,
    maxDownloadMbps: Number(Math.max(0, ...downVals).toFixed(2)),
    minDownloadMbps: Number(Math.min(...(downVals.length ? downVals : [0])).toFixed(2)),
    avgDownloadMbps: Number(
      (downVals.reduce((a, b) => a + b, 0) / Math.max(1, downVals.length)).toFixed(2)
    ),
    curUploadMbps: points[points.length - 1]?.uploadMbps ?? 0,
    maxUploadMbps: Number(Math.max(0, ...upVals).toFixed(2)),
    minUploadMbps: Number(Math.min(...(upVals.length ? upVals : [0])).toFixed(2)),
    avgUploadMbps: Number(
      (upVals.reduce((a, b) => a + b, 0) / Math.max(1, upVals.length)).toFixed(2)
    ),
  };
}

function buildFullOltGraphsPayload(
  state: SmartOltDatabaseState,
  oltId: number,
  liveMap?: Map<string, { downMbps: number; upMbps: number }>
) {
  const nowMs = Date.now();
  const oltsList =
    Array.isArray(state?.olts) && state.olts.length > 0
      ? state.olts.filter(Boolean)
      : INITIAL_DB_STATE.olts;
  const olt =
    oltsList.find((o) => o.id === oltId) ||
    oltsList[0] ||
    INITIAL_DB_STATE.olts[0];
  const effectiveOltId = olt?.id ?? 1;

  const onusList = Array.isArray(state?.onus) ? state.onus.filter(Boolean) : [];
  const oltConfiguredOnus = onusList.filter(
    (u) => u.olt_id === effectiveOltId && u.is_authorized
  );
  const totalOnlineOnus = oltConfiguredOnus.filter(
    (u) => u.phase_state === 'working'
  ).length;

  // 1. Physical Uplink Interfaces ONLY for this OLT (exclude any VLAN / loopback / subinterfaces)
  const rawUplinkPorts =
    Array.isArray(state?.uplink_ports) && state.uplink_ports.length > 0
      ? state.uplink_ports.filter(Boolean)
      : INITIAL_DB_STATE.uplink_ports;
  const uplinkRecords = rawUplinkPorts.filter(
    (u) =>
      u.olt_id === effectiveOltId &&
      /^(?:x?gei|smartgroup)(?:_|\d)/i.test(String(u.name || '').trim()) &&
      !String(u.name || '').includes('.')
  );
  const defaultPrimaryUplink =
    olt?.uplink_interface &&
    /^(?:x?gei|smartgroup)(?:_|\d)/i.test(olt.uplink_interface.trim()) &&
    !olt.uplink_interface.includes('.')
      ? olt.uplink_interface.trim()
      : 'xgei_1/19/1';
  const uplinkList =
    uplinkRecords.length > 0
      ? uplinkRecords
      : [
          {
            id: 1,
            olt_id: effectiveOltId,
            name: defaultPrimaryUplink,
            description: 'Core Router Uplink',
            type: 'Fiber' as const,
            admin_state: 'Enabled' as const,
            status: 'Up' as const,
            negotiation: 'Auto',
            mtu: 1500,
            wavelength: '1310 nm',
            temp_c: 41,
            pvid_untag: 41,
            tagged_vlans: '',
          },
          {
            id: 2,
            olt_id: effectiveOltId,
            name: 'gei_1/19/3',
            description: 'Core Router Backup Uplink',
            type: 'Fiber' as const,
            admin_state: 'Enabled' as const,
            status: 'Up' as const,
            negotiation: 'Auto',
            mtu: 1500,
            wavelength: '1310 nm',
            temp_c: 40,
            pvid_untag: 1,
            tagged_vlans: '',
          },
        ];

  const uplinks = uplinkList.map((u, idx) => {
    const ifName = u.name || `xgei_1/19/${idx + 1}`;
    const live = liveMap?.get(ifName.toLowerCase());
    const cleanDesc =
      u.description && !/^hybrid:|^trunk:|^vlan/i.test(u.description.trim())
        ? u.description.trim()
        : 'Uplink Interface';
    return {
      id: u.id || idx + 1,
      interfaceName: ifName,
      interfaceType: 'UPLINK' as const,
      title: `${ifName} — ${cleanDesc}`,
      subtitle: `${u.status || 'Up'} • Uplink • ${totalOnlineOnus} Active ONUs`,
      status: u.status || 'Up',
      activeOnus: totalOnlineOnus,
      totalOnus: oltConfiguredOnus.length,
      periods: {
        Live2h: buildOltInterfacePeriodSeries({
          oltId: effectiveOltId,
          interfaceName: ifName,
          interfaceType: 'UPLINK',
          activeOnuCount: totalOnlineOnus,
          operStatus: u.status || 'Up',
          period: 'Live2h',
          nowMs,
          liveDownMbps: live?.downMbps,
          liveUpMbps: live?.upMbps,
        }),
        Daily: buildOltInterfacePeriodSeries({
          oltId: effectiveOltId,
          interfaceName: ifName,
          interfaceType: 'UPLINK',
          activeOnuCount: totalOnlineOnus,
          operStatus: u.status || 'Up',
          period: 'Daily',
          nowMs,
          liveDownMbps: live?.downMbps,
          liveUpMbps: live?.upMbps,
        }),
        Weekly: buildOltInterfacePeriodSeries({
          oltId: effectiveOltId,
          interfaceName: ifName,
          interfaceType: 'UPLINK',
          activeOnuCount: totalOnlineOnus,
          operStatus: u.status || 'Up',
          period: 'Weekly',
          nowMs,
          liveDownMbps: live?.downMbps,
          liveUpMbps: live?.upMbps,
        }),
        Monthly: buildOltInterfacePeriodSeries({
          oltId: effectiveOltId,
          interfaceName: ifName,
          interfaceType: 'UPLINK',
          activeOnuCount: totalOnlineOnus,
          operStatus: u.status || 'Up',
          period: 'Monthly',
          nowMs,
          liveDownMbps: live?.downMbps,
          liveUpMbps: live?.upMbps,
        }),
        Yearly: buildOltInterfacePeriodSeries({
          oltId: effectiveOltId,
          interfaceName: ifName,
          interfaceType: 'UPLINK',
          activeOnuCount: totalOnlineOnus,
          operStatus: u.status || 'Up',
          period: 'Yearly',
          nowMs,
          liveDownMbps: live?.downMbps,
          liveUpMbps: live?.upMbps,
        }),
      },
    };
  });

  // 2. PON Ports for this OLT
  const rawPonPorts =
    Array.isArray(state?.pon_ports) && state.pon_ports.length > 0
      ? state.pon_ports.filter(Boolean)
      : INITIAL_DB_STATE.pon_ports;
  const filteredPonPorts = rawPonPorts
    .filter((p) => p.olt_id === effectiveOltId)
    .sort((a, b) => a.port_number - b.port_number);
  const ponRecords =
    filteredPonPorts.length > 0
      ? filteredPonPorts
      : INITIAL_DB_STATE.pon_ports;

  const ponPorts = ponRecords.map((p, idx) => {
    const portNum = p.port_number || idx + 1;
    const ifName = p.interface_name || `gpon-olt_1/${p.slot || 3}/${portNum}`;
    const portOnus = oltConfiguredOnus.filter((u) => u.port === portNum);
    const onlineCount =
      portOnus.filter((u) => u.phase_state === 'working').length ||
      p.online_onus ||
      0;
    const totalCount = Math.max(portOnus.length, p.total_onus || 0);
    const live = liveMap?.get(ifName.toLowerCase());
    const effectiveStatus = onlineCount > 0 ? 'Up' : p.oper_status || 'Up';
    const txDbm = typeof p.tx_power_dbm === 'number' ? p.tx_power_dbm : 5.2;

    return {
      id: p.id || portNum,
      portNumber: portNum,
      interfaceName: ifName,
      interfaceType: 'PON' as const,
      title: `${ifName} - ${p.description || `Slot ${p.slot || 3} Port ${portNum}`}`,
      subtitle: `${onlineCount}/${totalCount} ONUs Online • ${p.board_model || 'GTGH'} • Tx ${txDbm.toFixed(2)} dBm`,
      status: effectiveStatus,
      activeOnus: onlineCount,
      totalOnus: totalCount,
      periods: {
        Live2h: buildOltInterfacePeriodSeries({
          oltId: effectiveOltId,
          interfaceName: ifName,
          interfaceType: 'PON',
          activeOnuCount: onlineCount,
          operStatus: effectiveStatus,
          period: 'Live2h',
          nowMs,
          liveDownMbps: live?.downMbps,
          liveUpMbps: live?.upMbps,
        }),
        Daily: buildOltInterfacePeriodSeries({
          oltId: effectiveOltId,
          interfaceName: ifName,
          interfaceType: 'PON',
          activeOnuCount: onlineCount,
          operStatus: effectiveStatus,
          period: 'Daily',
          nowMs,
          liveDownMbps: live?.downMbps,
          liveUpMbps: live?.upMbps,
        }),
        Weekly: buildOltInterfacePeriodSeries({
          oltId: effectiveOltId,
          interfaceName: ifName,
          interfaceType: 'PON',
          activeOnuCount: onlineCount,
          operStatus: effectiveStatus,
          period: 'Weekly',
          nowMs,
          liveDownMbps: live?.downMbps,
          liveUpMbps: live?.upMbps,
        }),
        Monthly: buildOltInterfacePeriodSeries({
          oltId: effectiveOltId,
          interfaceName: ifName,
          interfaceType: 'PON',
          activeOnuCount: onlineCount,
          operStatus: effectiveStatus,
          period: 'Monthly',
          nowMs,
          liveDownMbps: live?.downMbps,
          liveUpMbps: live?.upMbps,
        }),
        Yearly: buildOltInterfacePeriodSeries({
          oltId: effectiveOltId,
          interfaceName: ifName,
          interfaceType: 'PON',
          activeOnuCount: onlineCount,
          operStatus: effectiveStatus,
          period: 'Yearly',
          nowMs,
          liveDownMbps: live?.downMbps,
          liveUpMbps: live?.upMbps,
        }),
      },
    };
  });

  return {
    oltId: effectiveOltId,
    oltName: olt?.name || 'ZTE OLT',
    timezone: 'Asia/Jakarta (WIB / UTC+7)',
    polledAtWib: formatJakartaDateTimeFull(nowMs),
    uplinks,
    ponPorts,
  };
}

// GET /api/olts/:id/graphs — Return 24-Hour (5-Min Interval), Daily, Weekly, Monthly, Yearly graphs for Uplinks & PON Ports
app.get('/api/olts/:id/graphs', async (req, res) => {
  try {
    const oltId = Number(req.params.id) || 1;
    const state = await loadDatabaseState();
    res.json({
      ok: true,
      ...buildFullOltGraphsPayload(state, oltId),
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: (err as Error).message });
  }
});

// POST /api/olts/:id/poll-graphs — Live Telnet poll `show interface` for OLT Uplinks & active PON ports
app.post('/api/olts/:id/poll-graphs', async (req, res) => {
  try {
    if (!checkApiRateLimit(req, 'olt-poll-graphs', 60, 60_000)) {
      res.status(429).json({ ok: false, error: 'Rate limit poll grafik OLT tercapai.' });
      return;
    }
    const oltId = Number(req.params.id) || 1;
    const state = await loadDatabaseState();
    const oltsList =
      Array.isArray(state?.olts) && state.olts.length > 0
        ? state.olts.filter(Boolean)
        : INITIAL_DB_STATE.olts;
    const olt =
      oltsList.find((o) => o.id === oltId) ||
      oltsList[0] ||
      INITIAL_DB_STATE.olts[0];
    if (isBlockedSsrfHost(olt.ip_address, { allowLoopback: false }) || !isValidTcpPort(olt.telnet_port)) {
      res.status(400).json({ ok: false, error: 'Alamat OLT diblokir oleh proteksi SSRF.' });
      return;
    }

    const uplinkIfs = (state?.uplink_ports || [])
      .filter(
        (u) =>
          u &&
          u.olt_id === olt.id &&
          /^(?:x?gei|smartgroup)(?:_|\d)/i.test(String(u.name || '').trim()) &&
          !String(u.name || '').includes('.')
      )
      .map((u) => u.name.trim());
    const activePonIfs = (state?.pon_ports || [])
      .filter(
        (p) =>
          p &&
          p.olt_id === olt.id &&
          /^gpon-olt_\d+\/\d+\/\d+$/i.test(String(p.interface_name || '').trim()) &&
          (p.total_onus > 0 ||
            (state?.onus || []).some(
              (u) => u && u.olt_id === olt.id && u.port === p.port_number
            ))
      )
      .map((p) => p.interface_name.trim());

    const fallbackUplink =
      olt.uplink_interface &&
      /^(?:x?gei|smartgroup)(?:_|\d)/i.test(olt.uplink_interface.trim()) &&
      !olt.uplink_interface.includes('.')
        ? olt.uplink_interface.trim()
        : 'xgei_1/19/1';

    const targetIfs = Array.from(
      new Set([
        ...(uplinkIfs.length > 0 ? uplinkIfs : [fallbackUplink, 'gei_1/19/3']),
        ...(activePonIfs.length > 0
          ? activePonIfs
          : ['gpon-olt_1/3/1', 'gpon-olt_1/3/2', 'gpon-olt_1/3/3', 'gpon-olt_1/3/4']),
      ])
    );

    const cmds = targetIfs.map((ifName) => `show interface ${ifName}`);
    const isBgGraphs = String(req.headers['x-background-poll'] || '') === '1';
    const telnetRes = await executeTelnetSession({
      host: olt.ip_address,
      port: olt.telnet_port,
      username: olt.olt_username,
      password: olt.olt_password,
      enablePassword: olt.enable_password,
      commands: cmds,
      timeoutMs: 30000,
      isBackground: isBgGraphs,
    });

    const nowMs = Date.now();
    const liveMap = new Map<string, { downMbps: number; upMbps: number }>();

    if (telnetRes.skipped || telnetRes.authLocked) {
      res.json({
        ok: !telnetRes.authLocked,
        skipped: Boolean(telnetRes.skipped),
        reachable: telnetRes.reachable,
        authLocked: Boolean(telnetRes.authLocked),
        error: telnetRes.error,
        ...buildFullOltGraphsPayload(state, olt.id, liveMap),
      });
      return;
    }

    if (telnetRes.reachable && telnetRes.output) {
      const parsedMap = parseZteMultiInterfaceTraffic(telnetRes.output);
      for (const [ifKey, parsed] of parsedMap.entries()) {
        const isUplink =
          /^(?:x?gei|smartgroup)(?:_|\d)/i.test(ifKey) && !ifKey.includes('.');
        const isPonPort = /^gpon-olt_\d+\/\d+\/\d+$/i.test(ifKey);
        if (!isUplink && !isPonPort) continue;
        const counterKey = `${olt.id}:${ifKey}`;
        const prev = lastOltIfCounterByKey.get(counterKey);

        let deltaDown: number | null = null;
        let deltaUp: number | null = null;

        if (
          prev &&
          nowMs > prev.atMs + 400 &&
          parsed.inBytes !== null &&
          parsed.outBytes !== null &&
          parsed.inBytes >= prev.inBytes &&
          parsed.outBytes >= prev.outBytes
        ) {
          const elapsedSec = (nowMs - prev.atMs) / 1000;
          const dInMbps = ((parsed.inBytes - prev.inBytes) * 8) / (elapsedSec * 1_000_000);
          const dOutMbps = ((parsed.outBytes - prev.outBytes) * 8) / (elapsedSec * 1_000_000);
          deltaDown = Number(Math.min(10000, isUplink ? dInMbps : dOutMbps).toFixed(2));
          deltaUp = Number(Math.min(10000, isUplink ? dOutMbps : dInMbps).toFixed(2));
        }

        const downMbps =
          deltaDown !== null && deltaDown > 0
            ? deltaDown
            : parsed.downloadMbps !== null
            ? Number(parsed.downloadMbps.toFixed(2))
            : 0;
        const upMbps =
          deltaUp !== null && deltaUp > 0
            ? deltaUp
            : parsed.uploadMbps !== null
            ? Number(parsed.uploadMbps.toFixed(2))
            : 0;

        if (parsed.inBytes !== null && parsed.outBytes !== null) {
          lastOltIfCounterByKey.set(counterKey, {
            atMs: nowMs,
            inBytes: parsed.inBytes,
            outBytes: parsed.outBytes,
            lastDownMbps: downMbps,
            lastUpMbps: upMbps,
          });
        }

        liveMap.set(ifKey, { downMbps, upMbps });
        recordOltInterfaceSample({
          olt_id: olt.id,
          interface_name: ifKey,
          interface_type: isUplink ? 'UPLINK' : 'PON',
          recorded_at: nowMs,
          download_mbps: downMbps,
          upload_mbps: upMbps,
          in_bytes: parsed.inBytes || 0,
          out_bytes: parsed.outBytes || 0,
        });
      }
    }

    res.json({
      ok: true,
      reachable: telnetRes.reachable,
      ...buildFullOltGraphsPayload(state, olt.id, liveMap),
    });
  } catch (err) {
    res.status(500).json({ ok: false, error: (err as Error).message });
  }
});

// POST /api/olts/:id/import-config — Parse `#show running-config` and populate PostgreSQL
app.post(
  '/api/olts/:id/import-config',
  requireRoles('ADMIN', 'OPERATOR', 'TECHNICIAN'),
  async (req, res) => {
    try {
      const authUser = (req as AuthedRequest).authUser;
      const oltId = Number(req.params.id);
      if (!Number.isInteger(oltId) || oltId <= 0) {
        res.status(400).json({ error: 'OLT ID tidak valid.' });
        return;
      }
      const { rawConfig } = (req.body || {}) as { rawConfig?: string };
      if (!rawConfig || !rawConfig.trim()) {
        res.status(400).json({ error: 'rawConfig is empty' });
        return;
      }
      if (rawConfig.length > 2_000_000) {
        res.status(413).json({ error: 'Ukuran konfigurasi terlalu besar (maks. 2MB).' });
        return;
      }

      const state = await loadDatabaseState();
      const olt = state.olts.find((o) => o.id === oltId) || state.olts[0];
      if (!olt) {
        res.status(404).json({ error: `OLT ID ${oltId} not found in database` });
        return;
      }

      const { nextState, summary } = applyRunningConfigAndLiveTelemetryToState({
        state,
        oltId: olt.id,
        rawConfig,
        rawUncfgOutput: rawConfig,
        rawStateOutput: rawConfig,
        rawCardOutput: rawConfig,
        sourceLabel: 'Manual Running-Config Import',
      });

      await saveDatabaseState(nextState);
      res.json({
        ok: true,
        imported: summary,
        state: sanitizeStateForClient(nextState, authUser?.role, authUser?.id),
      });
    } catch (err) {
      res.status(500).json({ error: (err as Error).message });
    }
  }
);

// POST /api/olts/:id/poll-uncfg — Strictly executes `show gpon onu uncfg` via Telnet (NO full OLT sync!)
app.post(
  '/api/olts/:id/poll-uncfg',
  requireRoles('ADMIN', 'OPERATOR', 'TECHNICIAN'),
  async (req, res) => {
    try {
      const authUser = (req as AuthedRequest).authUser;
      if (!checkApiRateLimit(req, 'poll-uncfg', 40, 60_000)) {
        res.status(429).json({ ok: false, error: 'Rate limit poll unconfigured ONU tercapai.' });
        return;
      }
      const oltId = Number(req.params.id);
      if (!Number.isInteger(oltId) || oltId <= 0) {
        res.status(400).json({ ok: false, error: 'OLT ID tidak valid.' });
        return;
      }
      const { manualCliOutput, oltRecord } = (req.body || {}) as {
        manualCliOutput?: string;
        oltRecord?: Partial<OltRecord>;
      };
      const state = await loadDatabaseState();
      const dbOlt = state.olts.find((o) => o.id === oltId) || state.olts[0];
      // Pastikan password yang dimasking ('••••••••') tidak pernah menimpa kredensial asli di DB
      const safeOverrideOlt = oltRecord
        ? {
            ...oltRecord,
            olt_password:
              oltRecord.olt_password && oltRecord.olt_password !== MASKED_SECRET
                ? oltRecord.olt_password
                : dbOlt?.olt_password || '',
            enable_password:
              oltRecord.enable_password && oltRecord.enable_password !== MASKED_SECRET
                ? oltRecord.enable_password
                : dbOlt?.enable_password || 'zxr10',
          }
        : undefined;

      const olt = dbOlt
        ? { ...dbOlt, ...(authUser?.role === 'ADMIN' && safeOverrideOlt ? safeOverrideOlt : {}), id: dbOlt.id }
        : authUser?.role === 'ADMIN' && oltRecord?.ip_address
        ? ({
            id: oltId,
            name: oltRecord.name || `OLT-${oltId}`,
            ip_address: oltRecord.ip_address,
            telnet_port: Number(oltRecord.telnet_port || 23),
            olt_username: oltRecord.olt_username || 'zte',
            olt_password:
              oltRecord.olt_password && oltRecord.olt_password !== MASKED_SECRET
                ? oltRecord.olt_password
                : '',
            enable_password:
              oltRecord.enable_password && oltRecord.enable_password !== MASKED_SECRET
                ? oltRecord.enable_password
                : 'zxr10',
          } as OltRecord)
        : undefined;

      if (!olt) {
        res.status(404).json({ ok: false, error: 'OLT not found in database' });
        return;
      }
      if (isBlockedSsrfHost(olt.ip_address, { allowLoopback: false }) || !isValidTcpPort(olt.telnet_port)) {
        res.status(400).json({ ok: false, error: 'Host atau port OLT tidak valid / diblokir oleh proteksi SSRF.' });
        return;
      }

      let rawOutput = manualCliOutput || '';
      let telnetReachable = Boolean(manualCliOutput);
      let telnetError: string | undefined;

      if (!rawOutput) {
        const isBgUncfg = String(req.headers['x-background-poll'] || '') === '1';
        const telnetRes = await executeTelnetSession({
          host: olt.ip_address,
          port: olt.telnet_port,
          username: olt.olt_username,
          password: olt.olt_password,
          enablePassword: olt.enable_password,
          commands: ['show gpon onu uncfg'],
          timeoutMs: 12000,
          isBackground: isBgUncfg,
        });
        telnetReachable = telnetRes.reachable;
        rawOutput = telnetRes.output;
        telnetError = telnetRes.error;

        if (telnetRes.authLocked) {
          res.json({
            ok: false,
            telnetReachable: true,
            authLocked: true,
            discoveredCount: 0,
            discovered: [],
            rawOutput,
            error: telnetError,
          });
          return;
        }

        if (!telnetRes.reachable) {
          const evalStatus = evaluateOltReachabilityStatus(
            olt.id,
            olt.status === 'OFFLINE' ? 'OFFLINE' : 'ONLINE',
            false
          );
          let nextState = state;
          if (evalStatus === 'OFFLINE') {
            const cascaded = cascadeOfflineOltsToOnusAndPorts({
              ...state,
              olts: state.olts.map((o) =>
                o.id === olt.id ? { ...o, status: 'OFFLINE' as const } : o
              ),
            });
            await saveDatabaseState(cascaded.state);
            nextState = cascaded.state;
          }
          res.json({
            ok: false,
            telnetReachable: false,
            discoveredCount: 0,
            discovered: [],
            rawOutput,
            error:
              telnetError ||
              `Gagal terhubung ke OLT ${olt.ip_address}:${olt.telnet_port} via Telnet`,
            state: sanitizeStateForClient(nextState, authUser?.role, authUser?.id),
          });
          return;
        }
        markOltReachable(olt.id);
      }

    const discovered = parseZteUncfgOutput(rawOutput);
    const latestState = await loadDatabaseState();

    // Pertahankan seluruh ONU terkonfigurasi tanpa menyentuh konfigurasi/VLAN/Zone/ODP OLT!
    const preservedOnus = latestState.onus.filter(
      (u) => u.olt_id !== olt.id || u.is_authorized
    );
    const prevUncfgBySn = new Map(
      latestState.onus
        .filter((u) => u.olt_id === olt.id && !u.is_authorized)
        .map((u) => [u.serial_number.toUpperCase(), u])
    );

    const seenUncfgSns = new Set<string>();
    const newUnconfiguredOnus: OnuRecord[] = [];
    const discoveredIso = new Date().toISOString();

    for (let i = 0; i < discovered.length; i++) {
      const d = discovered[i];
      const snUpper = d.serialNumber.toUpperCase();
      if (seenUncfgSns.has(snUpper)) continue;
      seenUncfgSns.add(snUpper);
      const prev = prevUncfgBySn.get(snUpper);

      newUnconfiguredOnus.push({
        id: prev?.id || Date.now() + i + Math.floor(Math.random() * 10000),
        olt_id: olt.id,
        pon_port_id: olt.id * 100 + d.port,
        board: d.slot,
        port: d.port,
        onu_index: null,
        serial_number: d.serialNumber,
        onu_type: d.onuModel || 'ALL',
        is_authorized: false,
        customer_name: null,
        address: null,
        external_id: d.serialNumber,
        zone_id: null,
        odb_id: null,
        odb_port: null,
        vlan_id:
          latestState.vlans.find((v) => v.olt_id === olt.id && v.vlan_id === 101)?.id ||
          latestState.vlans.find((v) => v.vlan_id === 101)?.id ||
          101,
        speed_profile_id: 1,
        tcont_profile_id: 1,
        onu_mode: 'Routing',
        wan_mode: 'PPPOE',
        config_method: 'OMCI',
        wan_remote_access: 'Enabled from everywhere in the internet',
        wan_remote_allowed_subnet: '0.0.0.0/0',
        tr069_profile_id: 1,
        tr069_status: 'DISABLED',
        tr069_last_inform: null,
        wifi_ssid: null,
        wifi_password: null,
        pppoe_username: null,
        pppoe_password: null,
        hotspot_bridge_vlan: null,
        admin_state: 'ENABLED',
        phase_state: 'Unconfigured',
        onu_rx_dbm: -21.5,
        onu_tx_dbm: 2.3,
        olt_rx_dbm: -24.8,
        distance_m: 480,
        temperature_c: 40,
        ip_address: null,
        firmware_ver: d.firmwareVersion || 'V2.1.0',
        detected_ago: prev?.detected_ago || discoveredIso,
        last_online_at: prev?.last_online_at || discoveredIso,
        last_offline_reason: 'Waiting Authorization',
      });
    }

    const nextState: SmartOltDatabaseState = {
      ...latestState,
      onus: [...preservedOnus, ...newUnconfiguredOnus],
    };
    await saveDatabaseState(nextState);

      res.json({
        ok: true,
        telnetReachable,
        discoveredCount: newUnconfiguredOnus.length,
        discovered,
        rawOutput,
        state: sanitizeStateForClient(nextState, authUser?.role, authUser?.id),
      });
    } catch (err) {
      res.status(500).json({ ok: false, error: (err as Error).message });
    }
  }
);

// ============================================================================
// 4. VITE MIDDLEWARE (DEV) OR STATIC ASSETS (PROD / DOCKER PORT 3004)
// ============================================================================
async function startServer() {
  const isProd = process.env.NODE_ENV === 'production';
  const port = Number(process.env.PORT) || 3000;

  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  const bindHost =
    process.env.BIND_HOST?.trim() ||
    (isProd && process.env.DOCKER_CONTAINER !== 'true' ? '127.0.0.1' : '0.0.0.0');

  app.listen(port, bindHost, () => {
    console.log(
      `[SmartOLT Server] Listening on http://${bindHost}:${port} | Anti-Scanner: ${STEALTH_BLOCK_SCANNERS ? 'ON' : 'OFF'} | IP Allowlist: ${ALLOWED_CLIENT_IPS.length > 0 ? ALLOWED_CLIENT_IPS.length + ' rules' : 'disabled'}`
    );
    void initPostgresConnection(currentPgConfig);
  });
}

startServer();
