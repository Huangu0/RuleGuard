import Database from 'better-sqlite3';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  AuditLog,
  CustomRule,
  EngineType,
  NodeGroup,
  ReleaseNodeTask,
  ReleaseRecord,
  RuleItem,
  RuleOverride,
  RuleSource,
  SensorNode,
} from '../src/types/ruleguard.ts';

const DATA_DIR = path.resolve(process.cwd(), 'data');
export const SNAPSHOT_DIR = path.join(DATA_DIR, 'snapshots');

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
if (!fs.existsSync(SNAPSHOT_DIR)) fs.mkdirSync(SNAPSHOT_DIR, { recursive: true });

export const db = new Database(path.join(DATA_DIR, 'ruleguard.sqlite'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

export function uid(prefix: string): string {
  return `${prefix}_${crypto.randomBytes(6).toString('hex')}`;
}

export function initSchema(): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS rule_sources (
      id TEXT PRIMARY KEY,
      engine_type TEXT NOT NULL DEFAULT 'suricata',
      name TEXT NOT NULL,
      slug TEXT NOT NULL UNIQUE,
      source_type TEXT NOT NULL DEFAULT 'online',
      url TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      enabled INTEGER NOT NULL DEFAULT 1,
      sync_schedule TEXT NOT NULL DEFAULT '0 2 * * *',
      rule_count INTEGER NOT NULL DEFAULT 0,
      version_hash TEXT NOT NULL DEFAULT '',
      last_synced_at TEXT NOT NULL,
      last_sync_status TEXT NOT NULL DEFAULT 'success'
    );

    CREATE TABLE IF NOT EXISTS rule_items (
      id TEXT PRIMARY KEY,
      engine_type TEXT NOT NULL DEFAULT 'suricata',
      source_id TEXT NOT NULL,
      sid INTEGER NOT NULL,
      rev INTEGER NOT NULL DEFAULT 1,
      action TEXT NOT NULL DEFAULT 'alert',
      protocol TEXT NOT NULL DEFAULT 'tcp',
      classtype TEXT NOT NULL DEFAULT 'misc-activity',
      msg TEXT NOT NULL,
      category TEXT NOT NULL DEFAULT 'emerging-misc',
      raw_rule TEXT NOT NULL,
      default_enabled INTEGER NOT NULL DEFAULT 1,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (source_id) REFERENCES rule_sources(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_rule_items_sid ON rule_items(sid);
    CREATE INDEX IF NOT EXISTS idx_rule_items_source ON rule_items(source_id);

    CREATE TABLE IF NOT EXISTS node_groups (
      id TEXT PRIMARY KEY,
      engine_type TEXT NOT NULL DEFAULT 'suricata',
      name TEXT NOT NULL,
      slug TEXT NOT NULL UNIQUE,
      environment TEXT NOT NULL DEFAULT 'production',
      description TEXT NOT NULL DEFAULT '',
      source_ids_json TEXT NOT NULL DEFAULT '[]',
      active_release_id TEXT,
      canary_release_id TEXT,
      suricata_vars_json TEXT NOT NULL DEFAULT '{}',
      pending_changes INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS rule_overrides (
      id TEXT PRIMARY KEY,
      engine_type TEXT NOT NULL DEFAULT 'suricata',
      group_id TEXT,
      match_type TEXT NOT NULL,
      match_value TEXT NOT NULL,
      action_type TEXT NOT NULL,
      target_value TEXT NOT NULL DEFAULT '',
      reason TEXT NOT NULL DEFAULT '',
      enabled INTEGER NOT NULL DEFAULT 1,
      created_by TEXT NOT NULL DEFAULT 'secops-admin',
      created_at TEXT NOT NULL,
      FOREIGN KEY (group_id) REFERENCES node_groups(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS custom_rules (
      id TEXT PRIMARY KEY,
      engine_type TEXT NOT NULL DEFAULT 'suricata',
      group_id TEXT,
      name TEXT NOT NULL,
      sid INTEGER NOT NULL,
      rev INTEGER NOT NULL DEFAULT 1,
      action TEXT NOT NULL DEFAULT 'alert',
      protocol TEXT NOT NULL DEFAULT 'http',
      classtype TEXT NOT NULL DEFAULT 'attempted-admin',
      msg TEXT NOT NULL,
      raw_rule TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      enabled INTEGER NOT NULL DEFAULT 1,
      validation_status TEXT NOT NULL DEFAULT 'valid',
      validation_message TEXT NOT NULL DEFAULT '语法与冲突校验通过',
      updated_by TEXT NOT NULL DEFAULT 'secops-admin',
      updated_at TEXT NOT NULL,
      FOREIGN KEY (group_id) REFERENCES node_groups(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS sensor_nodes (
      id TEXT PRIMARY KEY,
      engine_type TEXT NOT NULL DEFAULT 'suricata',
      hostname TEXT NOT NULL UNIQUE,
      ip TEXT NOT NULL,
      group_id TEXT NOT NULL,
      is_canary INTEGER NOT NULL DEFAULT 0,
      is_simulated INTEGER NOT NULL DEFAULT 1,
      suricata_version TEXT NOT NULL DEFAULT '7.0.8',
      arkime_node TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'online',
      current_release_id TEXT,
      current_version TEXT,
      rules_loaded INTEGER NOT NULL DEFAULT 0,
      rules_failed INTEGER NOT NULL DEFAULT 0,
      failed_rule_details_json TEXT NOT NULL DEFAULT '[]',
      reload_duration_ms INTEGER NOT NULL DEFAULT 0,
      last_reload_at TEXT,
      last_heartbeat_at TEXT NOT NULL,
      FOREIGN KEY (group_id) REFERENCES node_groups(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS releases (
      id TEXT PRIMARY KEY,
      engine_type TEXT NOT NULL DEFAULT 'suricata',
      group_id TEXT NOT NULL,
      version TEXT NOT NULL,
      mode TEXT NOT NULL DEFAULT 'canary',
      status TEXT NOT NULL DEFAULT 'validated',
      sha256 TEXT NOT NULL,
      total_rules INTEGER NOT NULL DEFAULT 0,
      disabled_rules INTEGER NOT NULL DEFAULT 0,
      modified_rules INTEGER NOT NULL DEFAULT 0,
      custom_rules INTEGER NOT NULL DEFAULT 0,
      validator_mode TEXT NOT NULL DEFAULT 'ast-strict-validator',
      notes TEXT NOT NULL DEFAULT '',
      diff_summary_json TEXT NOT NULL DEFAULT '{}',
      artifact_path TEXT NOT NULL,
      created_by TEXT NOT NULL DEFAULT 'secops-admin',
      created_at TEXT NOT NULL,
      completed_at TEXT,
      rollback_from_id TEXT,
      FOREIGN KEY (group_id) REFERENCES node_groups(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS release_node_tasks (
      id TEXT PRIMARY KEY,
      release_id TEXT NOT NULL,
      node_id TEXT NOT NULL,
      hostname TEXT NOT NULL,
      ip TEXT NOT NULL,
      batch TEXT NOT NULL DEFAULT 'full',
      stage TEXT NOT NULL DEFAULT 'pending',
      rules_loaded INTEGER NOT NULL DEFAULT 0,
      rules_failed INTEGER NOT NULL DEFAULT 0,
      reload_duration_ms INTEGER NOT NULL DEFAULT 0,
      error_message TEXT,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (release_id) REFERENCES releases(id) ON DELETE CASCADE,
      FOREIGN KEY (node_id) REFERENCES sensor_nodes(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id TEXT PRIMARY KEY,
      engine_type TEXT NOT NULL DEFAULT 'suricata',
      actor TEXT NOT NULL DEFAULT 'secops-admin',
      action TEXT NOT NULL,
      target_type TEXT NOT NULL,
      target_id TEXT NOT NULL,
      target_name TEXT NOT NULL,
      summary TEXT NOT NULL,
      details_json TEXT NOT NULL DEFAULT '{}',
      status TEXT NOT NULL DEFAULT 'success',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS system_settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
  `);

  // Safe migration for existing SQLite databases: add agent_version column to sensor_nodes
  const nodeCols = db.prepare(`PRAGMA table_info(sensor_nodes)`).all() as Array<{ name: string }>;
  if (!nodeCols.some((c) => c.name === 'agent_version')) {
    db.exec(`ALTER TABLE sensor_nodes ADD COLUMN agent_version TEXT NOT NULL DEFAULT ''`);
  }
}

export function getAgentAuthTokenInfo(): {
  token: string;
  source: 'env' | 'database';
  rotated_at: string;
} {
  const envToken = (process.env.RULEGUARD_AGENT_TOKEN || '').trim();
  if (envToken) {
    return {
      token: envToken,
      source: 'env',
      rotated_at: '由环境变量 RULEGUARD_AGENT_TOKEN 托管',
    };
  }

  const row = db
    .prepare(`SELECT value, updated_at FROM system_settings WHERE key = 'agent_auth_token'`)
    .get() as { value: string; updated_at: string } | undefined;

  if (row && row.value) {
    return { token: row.value, source: 'database', rotated_at: row.updated_at };
  }

  const generated = `rg_${crypto.randomBytes(24).toString('base64url')}`;
  const nowIso = new Date().toISOString();
  db.prepare(`INSERT OR REPLACE INTO system_settings (key, value, updated_at) VALUES ('agent_auth_token', ?, ?)`).run(
    generated,
    nowIso
  );
  return { token: generated, source: 'database', rotated_at: nowIso };
}

export function rotateAgentAuthToken(): {
  token: string;
  source: 'env' | 'database';
  rotated_at: string;
} {
  if ((process.env.RULEGUARD_AGENT_TOKEN || '').trim()) {
    throw new Error('当前接入密钥由服务端环境变量 RULEGUARD_AGENT_TOKEN 托管，请在环境配置中轮换');
  }
  const generated = `rg_${crypto.randomBytes(24).toString('base64url')}`;
  const nowIso = new Date().toISOString();
  db.prepare(`INSERT OR REPLACE INTO system_settings (key, value, updated_at) VALUES ('agent_auth_token', ?, ?)`).run(
    generated,
    nowIso
  );
  return { token: generated, source: 'database', rotated_at: nowIso };
}

export function writeAuditLog(entry: {
  engine_type?: EngineType;
  actor?: string;
  action: string;
  target_type: AuditLog['target_type'];
  target_id: string;
  target_name: string;
  summary: string;
  details?: Record<string, unknown>;
  status?: 'success' | 'failed';
}): void {
  db.prepare(
    `INSERT INTO audit_logs (id, engine_type, actor, action, target_type, target_id, target_name, summary, details_json, status, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    uid('aud'),
    entry.engine_type ?? 'suricata',
    entry.actor ?? 'secops-admin',
    entry.action,
    entry.target_type,
    entry.target_id,
    entry.target_name,
    entry.summary,
    JSON.stringify(entry.details ?? {}),
    entry.status ?? 'success',
    new Date().toISOString()
  );
}

export function incrementPendingChanges(groupId: string | null): void {
  if (groupId) {
    db.prepare(`UPDATE node_groups SET pending_changes = pending_changes + 1 WHERE id = ?`).run(groupId);
  } else {
    db.prepare(`UPDATE node_groups SET pending_changes = pending_changes + 1 WHERE engine_type = 'suricata'`).run();
  }
}

export function seedIfEmpty(): void {
  const existing = db.prepare('SELECT COUNT(*) as cnt FROM node_groups').get() as { cnt: number };
  if (existing.cnt > 0) return;

  const now = new Date();
  const hoursAgo = (h: number) => new Date(now.getTime() - h * 3600_000).toISOString();
  const minsAgo = (m: number) => new Date(now.getTime() - m * 60_000).toISOString();

  // 1. Seed Open-Source Rule Sources
  const sources = [
    {
      id: 'src_et_open',
      name: 'Emerging Threats Open (ET Open)',
      slug: 'et/open',
      source_type: 'online',
      url: 'https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz',
      description: 'Proofpoint 开源 Suricata 7 主力威胁检测规则集，涵盖恶意软件、C2、Web 漏洞利用、扫描与策略告警。',
      enabled: 1,
      sync_schedule: '0 2 * * *',
      version_hash: 'e7f91a3c8b204d1f',
      last_synced_at: hoursAgo(3),
    },
    {
      id: 'src_oisf_trafficid',
      name: 'OISF TrafficID',
      slug: 'oisf/trafficid',
      source_type: 'online',
      url: 'https://openinfosecfoundation.org/rules/trafficid/trafficid.rules',
      description: 'OISF 官方流量指纹与协议识别规则集，辅助 Arkime 会话上下文打标。',
      enabled: 1,
      sync_schedule: '0 3 * * *',
      version_hash: '904b2d77c311a8e2',
      last_synced_at: hoursAgo(5),
    },
    {
      id: 'src_pt_attack',
      name: 'PT Research Attack Detection',
      slug: 'ptresearch/attackdetection',
      source_type: 'online',
      url: 'https://raw.githubusercontent.com/ptresearch/AttackDetection/master/pt.rules.tar.gz',
      description: 'Positive Technologies 开源高精度漏洞利用与横向移动检测规则集。',
      enabled: 1,
      sync_schedule: '0 4 * * *',
      version_hash: '4c18be902da47f01',
      last_synced_at: hoursAgo(6),
    },
    {
      id: 'src_abuse_sslbl',
      name: 'Abuse.ch SSLBL JA3 & Cert Blacklist',
      slug: 'sslbl/ssl-fp-blacklist',
      source_type: 'online',
      url: 'https://sslbl.abuse.ch/blacklist/sslblacklist.rules',
      description: 'Abuse.ch 维护的恶意 TLS 证书指纹与僵尸网络加密通道黑名单规则集。',
      enabled: 0,
      sync_schedule: '0 */6 * * *',
      version_hash: '61a0f88c2291bc04',
      last_synced_at: hoursAgo(18),
    },
  ];

  const insertSource = db.prepare(
    `INSERT INTO rule_sources (id, engine_type, name, slug, source_type, url, description, enabled, sync_schedule, rule_count, version_hash, last_synced_at, last_sync_status)
     VALUES (?, 'suricata', ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, 'success')`
  );
  for (const s of sources) {
    insertSource.run(s.id, s.name, s.slug, s.source_type, s.url, s.description, s.enabled, s.sync_schedule, s.version_hash, s.last_synced_at);
  }

  // 2. Seed Realistic Suricata 7 Open-Source Rules
  const seedRules: Array<{
    source_id: string;
    sid: number;
    rev: number;
    action: string;
    protocol: string;
    classtype: string;
    category: string;
    msg: string;
    raw_rule: string;
  }> = [
    {
      source_id: 'src_et_open',
      sid: 2034647,
      rev: 5,
      action: 'alert',
      protocol: 'http',
      classtype: 'attempted-admin',
      category: 'emerging-exploit',
      msg: 'ET EXPLOIT Apache log4j RCE Attempt (http ldap)',
      raw_rule: 'alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"ET EXPLOIT Apache log4j RCE Attempt (http ldap)"; flow:established,to_server; http.header; content:"${jndi:ldap://"; fast_pattern; classtype:attempted-admin; sid:2034647; rev:5;)',
    },
    {
      source_id: 'src_et_open',
      sid: 2034649,
      rev: 4,
      action: 'alert',
      protocol: 'http',
      classtype: 'attempted-admin',
      category: 'emerging-exploit',
      msg: 'ET EXPLOIT Apache log4j RCE Attempt (http rmi)',
      raw_rule: 'alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"ET EXPLOIT Apache log4j RCE Attempt (http rmi)"; flow:established,to_server; http.header; content:"${jndi:rmi://"; fast_pattern; classtype:attempted-admin; sid:2034649; rev:4;)',
    },
    {
      source_id: 'src_et_open',
      sid: 2035461,
      rev: 3,
      action: 'alert',
      protocol: 'http',
      classtype: 'web-application-attack',
      category: 'emerging-web_specific_apps',
      msg: 'ET EXPLOIT Spring4Shell RCE Attempt (class.module.classLoader)',
      raw_rule: 'alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"ET EXPLOIT Spring4Shell RCE Attempt (class.module.classLoader)"; flow:established,to_server; http.request_body; content:"class.module.classLoader"; fast_pattern; classtype:web-application-attack; sid:2035461; rev:3;)',
    },
    {
      source_id: 'src_et_open',
      sid: 2028412,
      rev: 6,
      action: 'alert',
      protocol: 'http',
      classtype: 'trojan-activity',
      category: 'emerging-malware',
      msg: 'ET MALWARE Cobalt Strike Beacon Activity (GET)',
      raw_rule: 'alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"ET MALWARE Cobalt Strike Beacon Activity (GET)"; flow:established,to_server; http.method; content:"GET"; http.uri; content:"/submit.php?id="; fast_pattern; classtype:trojan-activity; sid:2028412; rev:6;)',
    },
    {
      source_id: 'src_et_open',
      sid: 2031205,
      rev: 2,
      action: 'alert',
      protocol: 'tls',
      classtype: 'trojan-activity',
      category: 'emerging-malware',
      msg: 'ET MALWARE Observed Sliver C2 TLS Certificate Pattern',
      raw_rule: 'alert tls $EXTERNAL_NET any -> $HOME_NET any (msg:"ET MALWARE Observed Sliver C2 TLS Certificate Pattern"; flow:established,to_client; tls.cert_subject; content:"CN=multiplayer"; fast_pattern; classtype:trojan-activity; sid:2031205; rev:2;)',
    },
    {
      source_id: 'src_et_open',
      sid: 2019401,
      rev: 12,
      action: 'alert',
      protocol: 'http',
      classtype: 'web-application-attack',
      category: 'emerging-web_server',
      msg: 'ET WEB_SERVER Possible SQL Injection UNION SELECT in URI',
      raw_rule: 'alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"ET WEB_SERVER Possible SQL Injection UNION SELECT in URI"; flow:established,to_server; http.uri; content:"UNION"; nocase; content:"SELECT"; nocase; distance:0; classtype:web-application-attack; sid:2019401; rev:12;)',
    },
    {
      source_id: 'src_et_open',
      sid: 2022973,
      rev: 5,
      action: 'alert',
      protocol: 'http',
      classtype: 'attempted-recon',
      category: 'emerging-scan',
      msg: 'ET SCAN Nuclei Vulnerability Scanner User-Agent Detected',
      raw_rule: 'alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"ET SCAN Nuclei Vulnerability Scanner User-Agent Detected"; flow:established,to_server; http.user_agent; content:"Nuclei"; fast_pattern; classtype:attempted-recon; sid:2022973; rev:5;)',
    },
    {
      source_id: 'src_et_open',
      sid: 2009582,
      rev: 7,
      action: 'alert',
      protocol: 'tcp',
      classtype: 'attempted-recon',
      category: 'emerging-scan',
      msg: 'ET SCAN NMAP -sS Window 1024 Port Scan',
      raw_rule: 'alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"ET SCAN NMAP -sS Window 1024 Port Scan"; flags:S,12; window:1024; threshold:type both, track by_src, count 20, seconds 60; classtype:attempted-recon; sid:2009582; rev:7;)',
    },
    {
      source_id: 'src_et_open',
      sid: 2027865,
      rev: 4,
      action: 'alert',
      protocol: 'dns',
      classtype: 'bad-unknown',
      category: 'emerging-dns',
      msg: 'ET DNS Query to Suspicious .top Dynamic DNS Domain',
      raw_rule: 'alert dns $HOME_NET any -> any any (msg:"ET DNS Query to Suspicious .top Dynamic DNS Domain"; dns.query; content:".top"; endswith; nocase; classtype:bad-unknown; sid:2027865; rev:4;)',
    },
    {
      source_id: 'src_et_open',
      sid: 2013504,
      rev: 8,
      action: 'alert',
      protocol: 'http',
      classtype: 'policy-violation',
      category: 'emerging-policy',
      msg: 'ET POLICY GNU/Linux APT User-Agent Outbound likely related to package management',
      raw_rule: 'alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"ET POLICY GNU/Linux APT User-Agent Outbound likely related to package management"; flow:established,to_server; http.user_agent; content:"Debian APT-HTTP/"; fast_pattern; classtype:policy-violation; sid:2013504; rev:8;)',
    },
    {
      source_id: 'src_et_open',
      sid: 2018959,
      rev: 6,
      action: 'alert',
      protocol: 'http',
      classtype: 'policy-violation',
      category: 'emerging-policy',
      msg: 'ET POLICY Curl User-Agent Outbound',
      raw_rule: 'alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"ET POLICY Curl User-Agent Outbound"; flow:established,to_server; http.user_agent; content:"curl/"; startswith; classtype:policy-violation; sid:2018959; rev:6;)',
    },
    {
      source_id: 'src_et_open',
      sid: 2024897,
      rev: 5,
      action: 'alert',
      protocol: 'smb',
      classtype: 'attempted-admin',
      category: 'emerging-exploit',
      msg: 'ET EXPLOIT Possible EternalBlue MS17-010 SMB Heap Overflow Attempt',
      raw_rule: 'alert smb any any -> $HOME_NET 445 (msg:"ET EXPLOIT Possible EternalBlue MS17-010 SMB Heap Overflow Attempt"; flow:established,to_server; content:"|ff|SMB|32 00|"; offset:4; depth:6; classtype:attempted-admin; sid:2024897; rev:5;)',
    },
    {
      source_id: 'src_et_open',
      sid: 2036112,
      rev: 3,
      action: 'alert',
      protocol: 'ssh',
      classtype: 'attempted-recon',
      category: 'emerging-scan',
      msg: 'ET SCAN LibSSH Based Brute-Force Scanner Client Banner',
      raw_rule: 'alert ssh $EXTERNAL_NET any -> $HOME_NET 22 (msg:"ET SCAN LibSSH Based Brute-Force Scanner Client Banner"; flow:established,to_server; ssh.software; content:"libssh"; nocase; classtype:attempted-recon; sid:2036112; rev:3;)',
    },
    {
      source_id: 'src_et_open',
      sid: 2038901,
      rev: 2,
      action: 'alert',
      protocol: 'http',
      classtype: 'web-application-attack',
      category: 'emerging-web_specific_apps',
      msg: 'ET EXPLOIT Path Traversal Attempt (/etc/passwd) in HTTP URI',
      raw_rule: 'alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"ET EXPLOIT Path Traversal Attempt (/etc/passwd) in HTTP URI"; flow:established,to_server; http.uri.raw; content:"../"; content:"/etc/passwd"; distance:0; classtype:web-application-attack; sid:2038901; rev:2;)',
    },
    {
      source_id: 'src_et_open',
      sid: 2041022,
      rev: 1,
      action: 'alert',
      protocol: 'http',
      classtype: 'policy-violation',
      category: 'emerging-info',
      msg: 'ET INFO Python-Requests User-Agent Detected Outbound',
      raw_rule: 'alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"ET INFO Python-Requests User-Agent Detected Outbound"; flow:established,to_server; http.user_agent; content:"python-requests/"; fast_pattern; classtype:policy-violation; sid:2041022; rev:1;)',
    },
    {
      source_id: 'src_et_open',
      sid: 2044118,
      rev: 3,
      action: 'alert',
      protocol: 'http',
      classtype: 'attempted-admin',
      category: 'emerging-exploit',
      msg: 'ET EXPLOIT Ivanti Connect Secure Auth Bypass Attempt (CVE-2023-46805)',
      raw_rule: 'alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"ET EXPLOIT Ivanti Connect Secure Auth Bypass Attempt (CVE-2023-46805)"; flow:established,to_server; http.uri.raw; content:"/api/v1/totp/user-backup-code/../../system/"; fast_pattern; classtype:attempted-admin; sid:2044118; rev:3;)',
    },
    // OISF TrafficID
    {
      source_id: 'src_oisf_trafficid',
      sid: 3000101,
      rev: 2,
      action: 'alert',
      protocol: 'tls',
      classtype: 'not-suspicious',
      category: 'trafficid-tls',
      msg: 'SURICATA TrafficID TLS 1.3 QUIC/HTTP3 Session Identified',
      raw_rule: 'alert tls any any -> any any (msg:"SURICATA TrafficID TLS 1.3 QUIC/HTTP3 Session Identified"; flow:established; tls.sni; bsize:>3; classtype:not-suspicious; sid:3000101; rev:2;)',
    },
    {
      source_id: 'src_oisf_trafficid',
      sid: 3000102,
      rev: 1,
      action: 'alert',
      protocol: 'http',
      classtype: 'not-suspicious',
      category: 'trafficid-http',
      msg: 'SURICATA TrafficID Kubernetes API Server Client Traffic',
      raw_rule: 'alert http $HOME_NET any -> $HOME_NET any (msg:"SURICATA TrafficID Kubernetes API Server Client Traffic"; flow:established,to_server; http.user_agent; content:"kubectl/"; fast_pattern; classtype:not-suspicious; sid:3000102; rev:1;)',
    },
    {
      source_id: 'src_oisf_trafficid',
      sid: 3000103,
      rev: 1,
      action: 'alert',
      protocol: 'ssh',
      classtype: 'not-suspicious',
      category: 'trafficid-ssh',
      msg: 'SURICATA TrafficID OpenSSH 9.x Client Handshake',
      raw_rule: 'alert ssh any any -> any any (msg:"SURICATA TrafficID OpenSSH 9.x Client Handshake"; flow:established,to_server; ssh.software; content:"OpenSSH_9."; fast_pattern; classtype:not-suspicious; sid:3000103; rev:1;)',
    },
    // PT Research Attack Detection
    {
      source_id: 'src_pt_attack',
      sid: 10004201,
      rev: 3,
      action: 'alert',
      protocol: 'http',
      classtype: 'attempted-admin',
      category: 'pt-exploit',
      msg: 'PT ATTACK Possible Fastjson AutoType Deserialization RCE Attempt',
      raw_rule: 'alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"PT ATTACK Possible Fastjson AutoType Deserialization RCE Attempt"; flow:established,to_server; http.request_body; content:"@type"; content:"JdbcRowSetImpl"; distance:0; classtype:attempted-admin; sid:10004201; rev:3;)',
    },
    {
      source_id: 'src_pt_attack',
      sid: 10004202,
      rev: 2,
      action: 'alert',
      protocol: 'http',
      classtype: 'web-application-attack',
      category: 'pt-webshell',
      msg: 'PT ATTACK Godzilla Webshell Default Encrypted Payload Pattern',
      raw_rule: 'alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"PT ATTACK Godzilla Webshell Default Encrypted Payload Pattern"; flow:established,to_server; http.method; content:"POST"; http.header; content:"Accept: text/html,application/xhtml+xml"; http.request_body; content:"pass="; startswith; classtype:web-application-attack; sid:10004202; rev:2;)',
    },
    {
      source_id: 'src_pt_attack',
      sid: 10004203,
      rev: 2,
      action: 'alert',
      protocol: 'smb',
      classtype: 'attempted-admin',
      category: 'pt-lateral',
      msg: 'PT ATTACK Impacket PsExec Remote Service Creation over SMB',
      raw_rule: 'alert smb $HOME_NET any -> $HOME_NET 445 (msg:"PT ATTACK Impacket PsExec Remote Service Creation over SMB"; flow:established,to_server; content:"svcctl"; nocase; content:"RemCom_communicaton"; nocase; distance:0; classtype:attempted-admin; sid:10004203; rev:2;)',
    },
    {
      source_id: 'src_pt_attack',
      sid: 10004204,
      rev: 1,
      action: 'alert',
      protocol: 'http',
      classtype: 'web-application-attack',
      category: 'pt-exploit',
      msg: 'PT ATTACK Nacos Default JWT Secret Auth Bypass Attempt',
      raw_rule: 'alert http any any -> $HOME_NET 8848 (msg:"PT ATTACK Nacos Default JWT Secret Auth Bypass Attempt"; flow:established,to_server; http.uri; content:"/nacos/v1/auth/users"; http.header; content:"User-Agent: Nacos-Server"; classtype:web-application-attack; sid:10004204; rev:1;)',
    },
    // Abuse.ch SSLBL
    {
      source_id: 'src_abuse_sslbl',
      sid: 9021001,
      rev: 1,
      action: 'alert',
      protocol: 'tls',
      classtype: 'trojan-activity',
      category: 'sslbl-blacklist',
      msg: 'SSLBL Malicious JA3 Fingerprint Detected (QakBot C2)',
      raw_rule: 'alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:"SSLBL Malicious JA3 Fingerprint Detected (QakBot C2)"; flow:established,to_server; ja3.hash; content:"72a589da586844d7f0818ce684948eea"; classtype:trojan-activity; sid:9021001; rev:1;)',
    },
    {
      source_id: 'src_abuse_sslbl',
      sid: 9021002,
      rev: 1,
      action: 'alert',
      protocol: 'tls',
      classtype: 'trojan-activity',
      category: 'sslbl-blacklist',
      msg: 'SSLBL Malicious TLS Certificate SHA1 (AsyncRAT C2)',
      raw_rule: 'alert tls $EXTERNAL_NET any -> $HOME_NET any (msg:"SSLBL Malicious TLS Certificate SHA1 (AsyncRAT C2)"; flow:established,to_client; tls.cert_fingerprint; content:"a4:3f:1c:91:e2:80:44:7b:2e:11"; classtype:trojan-activity; sid:9021002; rev:1;)',
    },
  ];

  const insertRule = db.prepare(
    `INSERT INTO rule_items (id, engine_type, source_id, sid, rev, action, protocol, classtype, msg, category, raw_rule, default_enabled, updated_at)
     VALUES (?, 'suricata', ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`
  );
  for (const r of seedRules) {
    insertRule.run(uid('rule'), r.source_id, r.sid, r.rev, r.action, r.protocol, r.classtype, r.msg, r.category, r.raw_rule, hoursAgo(3));
  }

  // Update rule_count per source
  db.exec(`
    UPDATE rule_sources
    SET rule_count = (SELECT COUNT(*) FROM rule_items WHERE rule_items.source_id = rule_sources.id)
  `);

  // 3. Seed Base Node Groups (Clean state: no fake nodes, releases, overrides, or audit logs)
  const insertGroup = db.prepare(
    `INSERT INTO node_groups (id, engine_type, name, slug, environment, description, source_ids_json, active_release_id, canary_release_id, suricata_vars_json, pending_changes, created_at)
     VALUES (?, 'suricata', ?, ?, ?, ?, ?, NULL, NULL, ?, 0, ?)`
  );

  insertGroup.run(
    'grp_prod_core',
    '生产核心区',
    'prod-core',
    'production',
    '核心数据中心镜像流量探针组（Arkime + Suricata 7 旁路检测），强调低误报与严格灰度验证。',
    JSON.stringify(['src_et_open', 'src_oisf_trafficid', 'src_pt_attack']),
    JSON.stringify({ HOME_NET: '[10.0.0.0/8,172.16.0.0/12]', EXTERNAL_NET: '!$HOME_NET' }),
    now.toISOString()
  );

  insertGroup.run(
    'grp_dmz_edge',
    'DMZ 边界区',
    'dmz-edge',
    'dmz',
    '互联网出口与 WAF 前置旁路/串联探针组，开启更高敏感度漏洞利用与扫描检测策略。',
    JSON.stringify(['src_et_open', 'src_pt_attack']),
    JSON.stringify({ HOME_NET: '[10.20.0.0/16]', EXTERNAL_NET: 'any' }),
    now.toISOString()
  );

  insertGroup.run(
    'grp_staging_lab',
    '测试验证区',
    'staging-lab',
    'staging',
    '新规则预演与回归验证探针组，用于新开源规则集及自定义规则上线前压测。',
    JSON.stringify(['src_et_open', 'src_oisf_trafficid', 'src_pt_attack', 'src_abuse_sslbl']),
    JSON.stringify({ HOME_NET: '[192.168.0.0/16]', EXTERNAL_NET: 'any' }),
    now.toISOString()
  );
}

// Helper mappers
export function mapRuleSource(row: Record<string, unknown>): RuleSource {
  return {
    id: String(row.id),
    engine_type: row.engine_type as EngineType,
    name: String(row.name),
    slug: String(row.slug),
    source_type: row.source_type as 'online' | 'offline',
    url: String(row.url),
    description: String(row.description),
    enabled: Boolean(row.enabled),
    sync_schedule: String(row.sync_schedule),
    rule_count: Number(row.rule_count),
    version_hash: String(row.version_hash),
    last_synced_at: String(row.last_synced_at),
    last_sync_status: row.last_sync_status as RuleSource['last_sync_status'],
  };
}

export function mapRuleItem(row: Record<string, unknown>): RuleItem {
  return {
    id: String(row.id),
    engine_type: row.engine_type as EngineType,
    source_id: String(row.source_id),
    source_name: row.source_name ? String(row.source_name) : undefined,
    sid: Number(row.sid),
    rev: Number(row.rev),
    action: String(row.action),
    protocol: String(row.protocol),
    classtype: String(row.classtype),
    msg: String(row.msg),
    category: String(row.category),
    raw_rule: String(row.raw_rule),
    default_enabled: Boolean(row.default_enabled),
    updated_at: String(row.updated_at),
  };
}

export function mapRuleOverride(row: Record<string, unknown>): RuleOverride {
  return {
    id: String(row.id),
    engine_type: row.engine_type as EngineType,
    group_id: row.group_id ? String(row.group_id) : null,
    group_name: row.group_name ? String(row.group_name) : undefined,
    match_type: row.match_type as RuleOverride['match_type'],
    match_value: String(row.match_value),
    action_type: row.action_type as RuleOverride['action_type'],
    target_value: String(row.target_value),
    reason: String(row.reason),
    enabled: Boolean(row.enabled),
    created_by: String(row.created_by),
    created_at: String(row.created_at),
  };
}

export function mapCustomRule(row: Record<string, unknown>): CustomRule {
  return {
    id: String(row.id),
    engine_type: row.engine_type as EngineType,
    group_id: row.group_id ? String(row.group_id) : null,
    group_name: row.group_name ? String(row.group_name) : undefined,
    name: String(row.name),
    sid: Number(row.sid),
    rev: Number(row.rev),
    action: String(row.action),
    protocol: String(row.protocol),
    classtype: String(row.classtype),
    msg: String(row.msg),
    raw_rule: String(row.raw_rule),
    description: String(row.description),
    enabled: Boolean(row.enabled),
    validation_status: row.validation_status as CustomRule['validation_status'],
    validation_message: String(row.validation_message),
    updated_by: String(row.updated_by),
    updated_at: String(row.updated_at),
  };
}

export function mapNodeGroup(row: Record<string, unknown>): NodeGroup {
  return {
    id: String(row.id),
    engine_type: row.engine_type as EngineType,
    name: String(row.name),
    slug: String(row.slug),
    environment: row.environment as NodeGroup['environment'],
    description: String(row.description),
    source_ids: JSON.parse(String(row.source_ids_json || '[]')),
    active_release_id: row.active_release_id ? String(row.active_release_id) : null,
    active_version: row.active_version ? String(row.active_version) : null,
    canary_release_id: row.canary_release_id ? String(row.canary_release_id) : null,
    canary_version: row.canary_version ? String(row.canary_version) : null,
    suricata_vars: JSON.parse(String(row.suricata_vars_json || '{}')),
    pending_changes: Number(row.pending_changes ?? 0),
    node_count: row.node_count !== undefined ? Number(row.node_count) : undefined,
    online_count: row.online_count !== undefined ? Number(row.online_count) : undefined,
    failed_rules_total: row.failed_rules_total !== undefined ? Number(row.failed_rules_total) : undefined,
    created_at: String(row.created_at),
  };
}

export function mapSensorNode(row: Record<string, unknown>): SensorNode {
  return {
    id: String(row.id),
    engine_type: row.engine_type as EngineType,
    hostname: String(row.hostname),
    ip: String(row.ip),
    group_id: String(row.group_id),
    group_name: row.group_name ? String(row.group_name) : undefined,
    is_canary: Boolean(row.is_canary),
    is_simulated: Boolean(row.is_simulated),
    suricata_version: String(row.suricata_version),
    agent_version: row.agent_version ? String(row.agent_version) : '',
    arkime_node: String(row.arkime_node),
    status: row.status as SensorNode['status'],
    current_release_id: row.current_release_id ? String(row.current_release_id) : null,
    current_version: row.current_version ? String(row.current_version) : null,
    rules_loaded: Number(row.rules_loaded ?? 0),
    rules_failed: Number(row.rules_failed ?? 0),
    failed_rule_details: JSON.parse(String(row.failed_rule_details_json || '[]')),
    reload_duration_ms: Number(row.reload_duration_ms ?? 0),
    last_reload_at: row.last_reload_at ? String(row.last_reload_at) : null,
    last_heartbeat_at: String(row.last_heartbeat_at),
  };
}

export function mapReleaseTask(row: Record<string, unknown>): ReleaseNodeTask {
  return {
    id: String(row.id),
    release_id: String(row.release_id),
    node_id: String(row.node_id),
    hostname: String(row.hostname),
    ip: String(row.ip),
    batch: row.batch as 'canary' | 'full',
    stage: row.stage as ReleaseNodeTask['stage'],
    rules_loaded: Number(row.rules_loaded ?? 0),
    rules_failed: Number(row.rules_failed ?? 0),
    reload_duration_ms: Number(row.reload_duration_ms ?? 0),
    error_message: row.error_message ? String(row.error_message) : null,
    updated_at: String(row.updated_at),
  };
}

export function mapRelease(row: Record<string, unknown>, tasks?: ReleaseNodeTask[]): ReleaseRecord {
  const diffRaw = JSON.parse(String(row.diff_summary_json || '{}'));
  return {
    id: String(row.id),
    engine_type: row.engine_type as EngineType,
    group_id: String(row.group_id),
    group_name: row.group_name ? String(row.group_name) : undefined,
    version: String(row.version),
    mode: row.mode as ReleaseRecord['mode'],
    status: row.status as ReleaseRecord['status'],
    sha256: String(row.sha256),
    total_rules: Number(row.total_rules),
    disabled_rules: Number(row.disabled_rules),
    modified_rules: Number(row.modified_rules),
    custom_rules: Number(row.custom_rules),
    validator_mode: String(row.validator_mode),
    notes: String(row.notes),
    diff_summary: {
      added: Number(diffRaw.added ?? 0),
      removed: Number(diffRaw.removed ?? 0),
      modified: Number(diffRaw.modified ?? 0),
      disabled: Number(diffRaw.disabled ?? 0),
      items: Array.isArray(diffRaw.items) ? diffRaw.items : [],
    },
    created_by: String(row.created_by),
    created_at: String(row.created_at),
    completed_at: row.completed_at ? String(row.completed_at) : null,
    rollback_from_id: row.rollback_from_id ? String(row.rollback_from_id) : null,
    tasks,
  };
}

export function mapAuditLog(row: Record<string, unknown>): AuditLog {
  return {
    id: String(row.id),
    engine_type: row.engine_type as EngineType,
    actor: String(row.actor),
    action: String(row.action),
    target_type: row.target_type as AuditLog['target_type'],
    target_id: String(row.target_id),
    target_name: String(row.target_name),
    summary: String(row.summary),
    details: JSON.parse(String(row.details_json || '{}')),
    status: row.status as 'success' | 'failed',
    created_at: String(row.created_at),
  };
}
