#!/usr/bin/env node
'use strict';

const net = require('node:net');
const tls = require('node:tls');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, execFileSync } = require('node:child_process');

const HELPER_VERSION = '1.2.4';
const ALLOWED_HOST = 'sslvpn.hosei.ac.jp';
const ALLOWED_PORT = 443;
const MOODLE_HOST = 'cms.cis.k.hosei.ac.jp';
const MOODLE_PORT = 443;
const SPLIT_SUBNET = '133.25.0.0/16';
const SPLIT_RESOLVER_DIR = '/etc/resolver';
const SPLIT_RESOLVER_PATH = '/etc/resolver/hosei.ac.jp';
const SPLIT_RESOLVER_HEADER = '# Managed by Hoppi Desk';
const UNIVERSITY_DNS_SERVERS = ['133.25.252.10', '133.25.242.141'];
const DEFAULT_SOCKET_PATH = '/var/run/hoppii-vpn-helper.sock';
const DEFAULT_MAX_SESSION_MS = 30 * 60 * 1000; // 30 minutes safety valve
const MAX_RECENT_LOGS = 25;
const RUNTIME_DIR = '/Library/Application Support/Hoppi VPN/runtime';
const NODE_PATH = path.join(RUNTIME_DIR, 'node');
const OPENFORTIVPN_PATH = path.join(RUNTIME_DIR, 'openfortivpn');

const GATEWAY_HANGUP_PATTERNS = [
  /modem hanging up/i,
  /modem hangup/i,
  /hangup\s*\(SIGHUP\)/i,
  /\bSIGHUP\b/i,
  /LCP\s+(?:close|terminated by peer)/i,
  /\bLogged out\.?/i,
  /\bLogging out\b/i,
];

function isGatewayHangupLog(line) {
  const text = String(line || '');
  return GATEWAY_HANGUP_PATTERNS.some(re => re.test(text));
}

function classifySessionExit({
  reachedUp = false,
  stoppedByCommand = false,
  reason = 'stop',
  exitCode = 0,
  logs = [],
  lastErrorLine = null,
} = {}) {
  if (stoppedByCommand || reason === 'stop-command' || reason === 'daemon-shutdown') {
    return { state: 'disconnected', disconnectReason: 'userRequested', lastError: null };
  }
  if (reason === 'max-session-timeout') {
    return { state: 'disconnected', disconnectReason: 'idleTimeout', lastError: null };
  }
  if (reachedUp) {
    if (reason === 'process-error') {
      return {
        state: 'error',
        disconnectReason: null,
        lastError: lastErrorLine || 'openfortivpn プロセスエラーが発生しました。',
      };
    }
    const hasHangupPattern = Array.isArray(logs) && logs.some(isGatewayHangupLog);
    const hangupInError = lastErrorLine ? isGatewayHangupLog(lastErrorLine) : false;
    if (hasHangupPattern || hangupInError) {
      return { state: 'disconnected', disconnectReason: 'idleTimeout', lastError: null };
    }
    return { state: 'disconnected', disconnectReason: 'gatewayClosed', lastError: null };
  }
  if (reason === 'process-error' || (reason === 'process-exit' && exitCode && exitCode !== 0)) {
    return {
      state: 'error',
      disconnectReason: null,
      lastError: lastErrorLine || `openfortivpn が終了コード ${exitCode} で終了しました。`,
    };
  }
  return { state: 'disconnected', disconnectReason: 'gatewayClosed', lastError: null };
}

function sanitizeLogLine(line, secrets = []) {
  let clean = String(line || '').replace(/[\r\n]+/g, ' ').trim();
  for (const secret of secrets) {
    if (secret && secret.length >= 3) {
      clean = clean.split(secret).join('[REDACTED]');
    }
  }
  return clean.replace(/(password\s*=\s*)(\S+)/gi, '$1[REDACTED]');
}

function validateStartRequest(req) {
  if (!req || typeof req !== 'object') {
    return { ok: false, error: 'リクエスト形式が不正です。' };
  }
  if (req.host !== ALLOWED_HOST) {
    return { ok: false, error: `許可されていないVPNゲートウェイです（許可: ${ALLOWED_HOST}）。` };
  }
  if (req.port !== ALLOWED_PORT) {
    return { ok: false, error: `許可されていないVPNポートです（許可: ${ALLOWED_PORT}）。` };
  }
  if (typeof req.trustedCert !== 'string' || !/^[0-9a-f]{64}$/i.test(req.trustedCert)) {
    return { ok: false, error: 'trusted-cert は64桁の16進数SHA-256フィンガープリントである必要があります。' };
  }
  if (typeof req.username !== 'string' || !req.username.trim() || /[\r\n\0]/.test(req.username)) {
    return { ok: false, error: '統合認証IDが不正です。' };
  }
  if (typeof req.password !== 'string' || !req.password || /[\r\n\0]/.test(req.password)) {
    return { ok: false, error: 'パスワードが不正です。' };
  }
  for (const field of ['cleanupPids', 'cleanupScdServiceIds']) {
    if (req[field] !== undefined && (!Array.isArray(req[field]) || req[field].length)) {
      return { ok: false, error: '後処理の対象はVPNヘルパーが管理します。' };
    }
  }
  const owner = typeof req.owner === 'string' && /^[A-Za-z0-9._-]{1,40}$/.test(req.owner) ? req.owner : 'client';
  const mode = req.mode === undefined ? 'split' : req.mode;
  if (mode !== 'split' && mode !== 'full') {
    return { ok: false, error: 'mode は split または full である必要があります。' };
  }
  return {
    ok: true,
    value: {
      host: ALLOWED_HOST,
      port: ALLOWED_PORT,
      username: req.username.trim(),
      password: req.password,
      trustedCert: req.trustedCert.toLowerCase(),
      owner,
      mode,
    },
  };
}

function parseScutilPppServiceIds(output) {
  const ids = new Set();
  const re = /State:\/Network\/Service\/([^/\s]+)\/PPP\b/g;
  let m;
  while ((m = re.exec(String(output || ''))) !== null) {
    if (m[1]) ids.add(m[1]);
  }
  return [...ids];
}

function trustedExecutable(file, { lstat = fs.lstatSync } = {}) {
  if (!path.isAbsolute(file) || file !== path.normalize(file)) return false;
  try {
    for (let current = file; ; current = path.dirname(current)) {
      const stat = lstat(current);
      if (stat.uid !== 0 || (stat.mode & 0o022)) return false;
      if (current === file ? (!stat.isFile() || !(stat.mode & 0o100)) : !stat.isDirectory()) return false;
      if (current === path.dirname(current)) return true;
    }
  } catch { return false; }
}

function defaultFindBinary() {
  return trustedExecutable(OPENFORTIVPN_PATH) ? OPENFORTIVPN_PATH : null;
}

function processIdentity(pid, execFile) {
  if (!Number.isInteger(pid) || pid <= 1) return '';
  try {
    return String(execFile('/bin/ps', ['-p', String(pid), '-o', 'lstart=', '-o', 'comm='], {
      encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'],
    })).trim();
  } catch { return ''; }
}

function defaultProbeMoodle(timeoutMs = 2500) {
  return new Promise(resolve => {
    let done = false;
    let timer;
    const socket = tls.connect({
      host: MOODLE_HOST,
      port: MOODLE_PORT,
      servername: MOODLE_HOST,
      rejectUnauthorized: true,
    });
    const finish = ok => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      socket.destroy();
      resolve(ok);
    };
    timer = setTimeout(() => finish(false), timeoutMs);
    timer.unref?.();
    socket.setTimeout(timeoutMs, () => finish(false));
    socket.once('secureConnect', () => finish(true));
    socket.once('error', () => finish(false));
  });
}

function formatConfig({ host, port, username, password, trustedCert, mode = 'split' }) {
  const full = mode === 'full';
  return [
    `host = ${host}`,
    `port = ${port}`,
    `username = ${username}`,
    `password = ${password}`,
    `trusted-cert = ${trustedCert}`,
    `set-dns = ${full ? 1 : 0}`,
    `set-routes = ${full ? 1 : 0}`,
    `pppd-use-peerdns = ${full ? 1 : 0}`,
    '',
  ].join('\n');
}

function sleep(ms) {
  return new Promise(resolve => {
    const t = setTimeout(resolve, ms);
    t.unref?.();
  });
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 1) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function createHelperServer({
  socketPath = process.env.HOPPI_VPN_SOCKET_PATH || DEFAULT_SOCKET_PATH,
  socketUid = process.env.HOPPI_VPN_SOCKET_UID ? Number(process.env.HOPPI_VPN_SOCKET_UID) : null,
  socketGid = process.env.HOPPI_VPN_SOCKET_GID ? Number(process.env.HOPPI_VPN_SOCKET_GID) : null,
  maxSessionMs = Number(process.env.HOPPI_VPN_MAX_SESSION_MS) || DEFAULT_MAX_SESSION_MS,
  findBinary = defaultFindBinary,
  probeMoodle = defaultProbeMoodle,
  spawnProc = spawn,
  execFile = execFileSync,
  mkdtempSync = fs.mkdtempSync,
  rmSync = fs.rmSync,
  mkdirSync = fs.mkdirSync,
  writeFileSync = fs.writeFileSync,
  readFileSync = fs.readFileSync,
  lstatSync = fs.lstatSync,
  existsSync = fs.existsSync,
  createWriteStream = fs.createWriteStream,
  splitResolverPath = SPLIT_RESOLVER_PATH,
  tmpdir = os.tmpdir,
  killPid = (pid, sig) => process.kill(pid, sig),
  pidAlive = isPidAlive,
  wait = sleep,
  identifyProcess = pid => processIdentity(pid, execFile),
  cleanupTimeoutMs = 10000,
  cleanupPollMs = 250,
} = {}) {
  let activeSession = null;
  let starting = null;
  let daemonState = 'disconnected'; // 'disconnected' | 'connecting' | 'connected' | 'error'
  let lastError = null;
  let lastDisconnectReason = null; // 'userRequested' | 'idleTimeout' | 'gatewayClosed' | null
  let lastSessionEndedAt = null;
  let lastSessionDurationSec = null;
  let lastMoodleReachable = null;
  let lastMoodleCheckedAt = null;
  const recentLogs = [];

  function pushLog(line) {
    if (!line) return;
    recentLogs.push(line);
    if (recentLogs.length > MAX_RECENT_LOGS) recentLogs.shift();
  }

  function listPppServiceIds() {
    try {
      const out = String(execFile('/usr/sbin/scutil', [], {
        input: 'list State:/Network/Service/.*/PPP\n',
        encoding: 'utf8',
        stdio: ['pipe', 'pipe', 'ignore'],
      }) || '');
      return parseScutilPppServiceIds(out);
    } catch {
      return [];
    }
  }

  function removeScdServiceKeys(serviceIds) {
    if (!serviceIds.length) return;
    const cmds = [];
    for (const sid of serviceIds) {
      if (!/^[A-Za-z0-9._-]+$/.test(sid)) continue;
      cmds.push(
        `remove State:/Network/Service/${sid}/DNS`,
        `remove State:/Network/Service/${sid}/PPP`,
        `remove State:/Network/Service/${sid}/IPv4`
      );
    }
    if (!cmds.length) return;
    try {
      execFile('/usr/sbin/scutil', [], {
        input: `${cmds.join('\n')}\n`,
        encoding: 'utf8',
        stdio: ['pipe', 'ignore', 'ignore'],
      });
    } catch {}
  }

  function listPppInterfaces() {
    try {
      const out = String(execFile('/sbin/ifconfig', ['-l'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }) || '');
      return out.trim().split(/\s+/).filter(name => /^ppp\d+$/.test(name));
    } catch {
      return [];
    }
  }

  function findPppInterface(beforeInterfaces = null) {
    const current = listPppInterfaces();
    if (beforeInterfaces) {
      return current.find(name => !beforeInterfaces.has(name)) || null;
    }
    return current[0] || null;
  }

  function isManagedSplitResolver(filePath) {
    try {
      const stat = lstatSync(filePath);
      if (stat.isSymbolicLink() || !stat.isFile()) return false;
      const content = String(readFileSync(filePath, 'utf8') || '');
      return content.startsWith(SPLIT_RESOLVER_HEADER);
    } catch {
      return false;
    }
  }

  function resolveGatewayRouteInfo() {
    try {
      const out = String(execFile('/sbin/route', ['-n', 'get', ALLOWED_HOST], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }) || '');
      const gwIp = (out.match(/route to:\s*([0-9.]+)/) || [])[1] || null;
      const gateway = (out.match(/gateway:\s*([0-9.]+)/) || [])[1] || null;
      return { gwIp, gateway };
    } catch {
      return { gwIp: null, gateway: null };
    }
  }

  function applySplitTunnel(session, emitLog) {
    if (session.mode !== 'split' || session.splitApplied) return;
    const pppIface = findPppInterface(session.beforePppInterfaces);
    if (!pppIface) {
      emitLog('WARN:   No new ppp interface found for split-tunnel.');
      return;
    }
    session.pppInterface = pppIface;
    session.splitApplied = true;
    // Pin the VPN gateway host route via the physical default gateway so 133.25.0.0/16 never loops sslvpn traffic into ppp0.
    const { gwIp, gateway } = session.gatewayRoute || resolveGatewayRouteInfo();
    if (gwIp && gateway) {
      try {
        execFile('/sbin/route', ['-n', 'add', '-host', gwIp, gateway], { stdio: ['ignore', 'ignore', 'ignore'] });
        session.addedGatewayHost = gwIp;
      } catch {}
    }
    try {
      execFile('/sbin/route', ['-n', 'add', '-net', SPLIT_SUBNET, '-interface', pppIface], { stdio: ['ignore', 'ignore', 'ignore'] });
      session.addedSplitRoute = true;
      emitLog(`INFO:   Split-tunnel route added (${SPLIT_SUBNET} -> ${pppIface}).`);
    } catch (err) {
      emitLog(`WARN:   Failed to add split-tunnel route (${SPLIT_SUBNET} -> ${pppIface}): ${err.message}`);
    }
    try {
      mkdirSync(path.dirname(splitResolverPath), { recursive: true, mode: 0o755 });
      const content = [
        `${SPLIT_RESOLVER_HEADER} VPN split-tunnel (auto-removed on disconnect)`,
        ...UNIVERSITY_DNS_SERVERS.map(ip => `nameserver ${ip}`),
        '',
      ].join('\n');
      try {
        writeFileSync(splitResolverPath, content, { flag: 'wx', mode: 0o644 });
      } catch (writeErr) {
        if (writeErr && writeErr.code === 'EEXIST' && isManagedSplitResolver(splitResolverPath)) {
          rmSync(splitResolverPath, { force: true });
          writeFileSync(splitResolverPath, content, { flag: 'wx', mode: 0o644 });
          emitLog(`INFO:   Replaced stale managed split DNS resolver (${splitResolverPath}).`);
        } else {
          throw writeErr;
        }
      }
      session.addedSplitResolver = true;
      emitLog(`INFO:   Split DNS resolver configured (${splitResolverPath}).`);
    } catch (err) {
      emitLog(`WARN:   Failed to write split DNS resolver (${splitResolverPath}): ${err.message}`);
    }
  }

  function removeSplitTunnelArtifacts(session, emitLog) {
    if (isManagedSplitResolver(splitResolverPath)) {
      try {
        rmSync(splitResolverPath, { force: true });
        emitLog(`INFO:   Removed split DNS resolver (${splitResolverPath}).`);
      } catch {}
    }
    if (session?.addedSplitRoute) try {
      execFile('/sbin/route', ['-n', 'delete', '-net', SPLIT_SUBNET], { stdio: ['ignore', 'ignore', 'ignore'] });
      if (session?.addedSplitRoute) emitLog(`INFO:   Removed split-tunnel route (${SPLIT_SUBNET}).`);
    } catch {}
    if (session?.addedGatewayHost) {
      try {
        execFile('/sbin/route', ['-n', 'delete', '-host', session.addedGatewayHost], { stdio: ['ignore', 'ignore', 'ignore'] });
      } catch {}
    }
  }

  function hasUniversityDns() {
    try {
      const out = String(execFile('/usr/sbin/scutil', ['--dns'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }) || '');
      return /nameserver\[\d+\]\s*:\s*133\.25\./.test(out);
    } catch {
      return false;
    }
  }

  function findChildPppdPid(parentPid) {
    if (!Number.isInteger(parentPid) || parentPid <= 1) return null;
    try {
      const out = String(execFile('/usr/bin/pgrep', ['-P', String(parentPid), '-x', 'pppd'], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      }) || '').trim();
      const first = Number(out.split(/\r?\n/)[0]);
      return Number.isInteger(first) && first > 1 ? first : null;
    } catch {
      return null;
    }
  }

  function sendMsg(socket, obj) {
    if (!socket || socket.destroyed || !socket.writable) return;
    try {
      socket.write(`${JSON.stringify(obj)}\n`);
    } catch {}
  }

  function buildStatusPayload() {
    return {
      type: 'status',
      version: HELPER_VERSION,
      state: daemonState,
      running: !!(activeSession || starting),
      host: ALLOWED_HOST,
      port: ALLOWED_PORT,
      pid: activeSession?.child?.pid || null,
      owner: activeSession?.owner || null,
      startedAt: activeSession?.startedAt || null,
      moodleReachable: lastMoodleReachable,
      moodleCheckedAt: lastMoodleCheckedAt,
      lastError,
      lastDisconnectReason,
      lastSessionEndedAt,
      lastSessionDurationSec,
      recentLogs: [...recentLogs],
    };
  }

  async function terminatePidGracefully(pid, identity, maxSteps, stepMs = 500) {
    const sameProcess = () => !!identity && pidAlive(pid) && identifyProcess(pid) === identity;
    if (!sameProcess()) return;
    try { killPid(pid, 'SIGTERM'); } catch {}
    for (let i = 0; i < maxSteps; i++) {
      if (!sameProcess()) return;
      await wait(stepMs);
    }
    if (sameProcess()) {
      try { killPid(pid, 'SIGKILL'); } catch {}
    }
  }

  function pppServiceIdentity(id, pid) {
    if (!pid || !/^[A-Za-z0-9._-]+$/.test(id)) return '';
    try {
      const state = String(execFile('/usr/sbin/scutil', [], {
        input: `show State:/Network/Service/${id}/PPP\n`,
        encoding: 'utf8', stdio: ['pipe', 'pipe', 'ignore'],
      }));
      const owner = state.match(/^\s*(?:pid|processid)\s*:\s*(\d+)\s*$/im);
      return Number(owner?.[1]) === pid ? state.trim() : '';
    } catch { return ''; }
  }

  function trackSessionState(session) {
    if (!session.pppdPid && session.child.pid && session.vpnIdentity && identifyProcess(session.child.pid) === session.vpnIdentity) {
      const pid = findChildPppdPid(session.child.pid);
      const identity = identifyProcess(pid);
      if (identity) { session.pppdPid = pid; session.pppdIdentity = identity; }
    }
    if (!session.pppdIdentity || identifyProcess(session.pppdPid) !== session.pppdIdentity) return;
    for (const id of listPppServiceIds()) {
      if (session.beforePppIds.has(id)) continue;
      const identity = pppServiceIdentity(id, session.pppdPid);
      if (identity) session.sessionPppIds.set(id, identity);
    }
  }

  function collectRemainingCleanupArtifacts(session) {
    const remaining = [];
    const pppIface = session?.pppInterface
      ? (listPppInterfaces().includes(session.pppInterface) ? session.pppInterface : null)
      : findPppInterface(session?.beforePppInterfaces);
    if (pppIface) remaining.push({ kind: 'ppp', detail: `ppp (${pppIface})` });
    if (hasUniversityDns()) remaining.push({ kind: 'dns', detail: '大学DNS (133.25.*)' });
    if (isManagedSplitResolver(splitResolverPath)) remaining.push({ kind: 'resolver', detail: `resolver (${splitResolverPath})` });
    return remaining;
  }

  async function teardownSession(session, reason = 'stop') {
    if (!session || session.tearingDown) {
      return session?.teardownPromise || Promise.resolve();
    }
    session.tearingDown = true;
    session.teardownPromise = (async () => {
      clearInterval(session.trackTimer);
      clearTimeout(session.maxTimer);

      trackSessionState(session);
      const vpnPid = session.child?.pid;
      if (vpnPid && pidAlive(vpnPid) && !session.exited) {
        session.emitLog(`INFO:   Stopping openfortivpn (${reason})...`);
        try {
          await terminatePidGracefully(vpnPid, session.vpnIdentity, 20, 500);
        } catch {}
      }

      const pppdPid = session.pppdPid;
      if (pppdPid && pidAlive(pppdPid)) {
        session.emitLog(`INFO:   Stopping child pppd (${pppdPid})...`);
        try {
          await terminatePidGracefully(pppdPid, session.pppdIdentity, 10, 500);
        } catch {}
        if (pidAlive(pppdPid)) {
          session.emitLog(`WARN:   Force-killing unresponsive pppd (${pppdPid})`);
        }
      }

      try {
        removeSplitTunnelArtifacts(session, session.emitLog);
      } catch {}

      // Remove ONLY PPP service state keys created during THIS session.
      const removeSessionScdKeys = verbose => {
        const newIds = [...session.sessionPppIds].filter(([id, identity]) => pppServiceIdentity(id, session.pppdPid) === identity).map(([id]) => id);
        if (newIds.length > 0) {
          const list = newIds;
          if (verbose) {
            session.emitLog(`INFO:   Removing SCDynamicStore PPP state for service ${list.join(', ')}...`);
          }
          removeScdServiceKeys(list);
        }
      };
      try {
        removeSessionScdKeys(true);
      } catch {}

      // Poll up to cleanupTimeoutMs (default 10s) for macOS configd/mDNSResponder/interface propagation.
      const maxChecks = Math.max(1, Math.ceil(cleanupTimeoutMs / Math.max(1, cleanupPollMs)));
      let remaining = collectRemainingCleanupArtifacts(session);
      for (let i = 0; i < maxChecks && remaining.length > 0; i++) {
        await wait(cleanupPollMs);
        if (remaining.some(item => item.kind === 'resolver')) {
          try { removeSplitTunnelArtifacts(session, () => {}); } catch {}
        }
        if (remaining.some(item => item.kind === 'dns')) {
          try { removeSessionScdKeys(false); } catch {}
        }
        remaining = collectRemainingCleanupArtifacts(session);
      }

      try { session.writer?.destroy(); } catch {}
      try { rmSync(session.dir, { recursive: true, force: true }); } catch {}

      if (activeSession === session) {
        activeSession = null;
      }
      const endedAtMs = Date.now();
      const baseMs = session.upAtMs || session.startedAtMs || endedAtMs;
      lastSessionEndedAt = new Date(endedAtMs).toISOString();
      lastSessionDurationSec = Math.max(0, Math.round((endedAtMs - baseMs) / 1000));
      const classification = classifySessionExit({
        reachedUp: !!session.reachedUp,
        stoppedByCommand: !!session.stoppedByCommand,
        reason,
        exitCode: session.exitCode,
        logs: session.sessionLogs,
        lastErrorLine: session.lastErrorLine,
      });
      if (remaining.length > 0) {
        const detailText = remaining.map(item => item.detail).join(' / ');
        session.emitLog(`WARN:   Cleanup incomplete after ${cleanupTimeoutMs}ms: ${detailText}`);
        daemonState = 'error';
        lastError = `切断後の後始末が未完了です（残存: ${detailText}）。`;
        lastDisconnectReason = classification.disconnectReason;
      } else {
        daemonState = classification.state;
        lastError = classification.lastError;
        lastDisconnectReason = classification.disconnectReason;
      }
      sendMsg(session.socket, { type: 'exit', code: session.exitCode ?? 0 });
    })();
    return session.teardownPromise;
  }

  async function startSession(socket, rawReq) {
    if (activeSession || starting) {
      sendMsg(socket, { type: 'error', code: 'SESSION_ACTIVE', message: '別のVPNセッションが実行中です。' });
      return;
    }
    const validated = validateStartRequest(rawReq);
    if (!validated.ok) {
      sendMsg(socket, { type: 'error', code: 'INVALID_REQUEST', message: validated.error });
      return;
    }
    const reservation = { cancelled: false, done: null };
    starting = reservation;
    daemonState = 'connecting';
    lastError = null;
    lastDisconnectReason = null;
    let dir;
    reservation.done = (async () => {
      const binary = await findBinary();
      if (reservation.cancelled) {
        sendMsg(socket, { type: 'error', code: 'START_CANCELLED', message: 'VPN接続の開始を取り消しました。' });
        daemonState = 'disconnected';
        lastDisconnectReason = 'userRequested';
        return;
      }
      if (!binary) throw Error('管理者が導入した openfortivpn が見つかりません。');
      dir = mkdtempSync(path.join(tmpdir(), 'hoppi-vpn-helper-'));
      launchSession(socket, validated.value, binary, dir);
    })();
    try {
      await reservation.done;
    } catch (error) {
      if (activeSession && activeSession.dir === dir) {
        activeSession.exitCode=1;
        activeSession.emitLog('ERROR:  VPNの起動処理に失敗しました。');
        await teardownSession(activeSession,'process-error');
      } else if (!activeSession) {
        if (dir) try { rmSync(dir, { recursive: true, force: true }); } catch {}
        daemonState = 'error';
        lastError = error.message;
      }
      throw error;
    } finally { if (starting === reservation) starting = null; }
  }

  function launchSession(socket, params, binary, dir) {
    const secrets = [params.password];
    const inFifo = path.join(dir, 'in.fifo');
    execFile('/usr/bin/mkfifo', ['-m', '0600', inFifo]);

    let session;
    const emitLog = rawLine => {
      const line = sanitizeLogLine(rawLine, secrets);
      if (!line) return;
      pushLog(line);
      if (session) {
        session.sessionLogs.push(line);
        if (session.sessionLogs.length > 100) session.sessionLogs.shift();
      }
      if (/ERROR:/i.test(line) && session) session.lastErrorLine = line;
      if (/Tunnel is up and running/i.test(line) && session && !session.tearingDown) {
        if (!session.reachedUp) {
          session.reachedUp = true;
          session.upAtMs = Date.now();
        }
        trackSessionState(session);
        if (session.mode === 'split') {
          applySplitTunnel(session, emitLog);
        }
        daemonState = 'connected';
        lastError = null;
        probeMoodle().then(ok => {
          lastMoodleReachable = ok;
          lastMoodleCheckedAt = new Date().toISOString();
        }).catch(() => {});
      }
      sendMsg(session?.socket || socket, { type: 'log', line });
    };

    const beforePppIds = new Set(listPppServiceIds());
    const beforePppInterfaces = new Set(listPppInterfaces());
    const sessionPppIds = new Map();
    const gatewayRoute = params.mode === 'split' ? resolveGatewayRouteInfo() : null;

    const child = spawnProc(binary, ['-c', inFifo], {
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { PATH:'/usr/bin:/bin:/usr/sbin:/sbin', OPENSSL_CONF:'/dev/null', OPENSSL_MODULES:RUNTIME_DIR }
    });
    const startedAtMs = Date.now();
    session = {
      socket,
      owner: params.owner,
      mode: params.mode,
      gatewayRoute,
      splitApplied: false,
      pppInterface: null,
      addedSplitRoute: false,
      addedSplitResolver: false,
      addedGatewayHost: null,
      dir,
      child,
      writer: null,
      beforePppIds,
      beforePppInterfaces,
      sessionPppIds,
      pppdPid: null,
      pppdIdentity: '',
      vpnIdentity: identifyProcess(child.pid),
      startedAt: new Date(startedAtMs).toISOString(),
      startedAtMs,
      reachedUp: false,
      upAtMs: null,
      sessionLogs: [],
      exited: false,
      exitCode: null,
      stoppedByCommand: false,
      lastErrorLine: null,
      tearingDown: false,
      teardownPromise: null,
      trackTimer: null,
      maxTimer: null,
      emitLog,
    };
    activeSession = session;

    const handleStream = stream => {
      let buf = '';
      stream?.on('data', chunk => {
        buf += chunk.toString('utf8');
        const lines = buf.split(/\r?\n/);
        buf = lines.pop() || '';
        for (const raw of lines) emitLog(raw);
      });
      stream?.on('end', () => {
        if (buf) {
          emitLog(buf);
          buf = '';
        }
      });
    };
    handleStream(child.stdout);
    handleStream(child.stderr);

    // Stream config via in.fifo (kernel pipe buffer only; never written to disk blocks).
    const writer = createWriteStream(inFifo, { flags: 'w' });
    session.writer = writer;
    writer.on('error', () => {
      if (session.tearingDown || session.exited) return;
      session.exitCode=1;
      emitLog('ERROR:  VPN設定を子プロセスへ渡せませんでした。');
      teardownSession(session, 'process-error').catch(() => {});
    });
    writer.on('finish', () => {
      if (!session.tearingDown && !session.exited) {
        sendMsg(session.socket, { type: 'started' });
      }
    });
    writer.end(formatConfig(params), 'utf8');

    session.trackTimer = setInterval(() => {
      if (session.exited || session.tearingDown) return;
      trackSessionState(session);
    }, 500);
    session.trackTimer.unref?.();

    session.maxTimer = setTimeout(() => {
      teardownSession(session, 'max-session-timeout').catch(() => {});
    }, maxSessionMs);
    session.maxTimer.unref?.();

    child.on('error', err => {
      session.exited = true;
      session.exitCode = 1;
      emitLog(`ERROR:  openfortivpn process error: ${err.message}`);
      teardownSession(session, 'process-error').catch(() => {});
    });

    child.on('close', code => {
      session.exited = true;
      session.exitCode = code ?? 1;
      teardownSession(session, 'process-exit').catch(() => {});
    });

    // Helper owns the session: if a client UI restarts or reloads, keep the VPN alive
    // (protected by maxSessionMs and explicit stop) and detach the closed socket.
    socket.on('close', () => {
      if (session.socket === socket) {
        session.socket = null;
      }
    });
  }

  const server = net.createServer(socket => {
    let buffer = '';
    socket.on('error', () => {});
    socket.on('data', chunk => {
      buffer += chunk.toString('utf8');
      if (buffer.length > 65536) {
        sendMsg(socket, { type: 'error', code: 'PAYLOAD_TOO_LARGE', message: 'リクエストが大きすぎます。' });
        socket.destroy();
        return;
      }
      const lines = buffer.split('\n');
      buffer = lines.pop() || '';
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        let msg;
        try {
          msg = JSON.parse(trimmed);
        } catch {
          sendMsg(socket, { type: 'error', code: 'INVALID_JSON', message: 'JSONの解析に失敗しました。' });
          continue;
        }
        if (!msg || typeof msg !== 'object' || Array.isArray(msg)) {
          sendMsg(socket, { type: 'error', code: 'INVALID_REQUEST', message: 'リクエスト形式が不正です。' });
          continue;
        }
        if (msg.type === 'status') {
          if (msg.probe) {
            probeMoodle().then(ok => {
              lastMoodleReachable = ok;
              lastMoodleCheckedAt = new Date().toISOString();
              sendMsg(socket, buildStatusPayload());
            }).catch(() => sendMsg(socket, buildStatusPayload()));
          } else {
            sendMsg(socket, buildStatusPayload());
          }
        } else if (msg.type === 'start') {
          startSession(socket, msg).catch(err => {
            sendMsg(socket, { type: 'error', code: 'START_FAILED', message: err.message });
          });
        } else if (msg.type === 'stop') {
          if (starting && !activeSession) {
            starting.cancelled = true;
            starting.done.then(() => sendMsg(socket, { type: 'stopped', ok: true, wasRunning: true, state: daemonState }),
              err => sendMsg(socket, { type: 'error', code: 'STOP_FAILED', message: err.message }));
          } else if (!activeSession) {
            daemonState = 'disconnected';
            lastError = null;
            sendMsg(socket, { type: 'stopped', ok: true, wasRunning: false, state: daemonState });
          } else {
            activeSession.stoppedByCommand = true;
            teardownSession(activeSession, 'stop-command')
              .then(() => sendMsg(socket, { type: 'stopped', ok: true, wasRunning: true, state: daemonState, lastError }))
              .catch(err => sendMsg(socket, { type: 'error', code: 'STOP_FAILED', message: err.message }));
          }
        } else {
          sendMsg(socket, { type: 'error', code: 'UNKNOWN_COMMAND', message: '未対応のコマンドです。' });
        }
      }
    });
  });

  function listen() {
    return new Promise((resolve, reject) => {
      try {
        if (fs.existsSync(socketPath)) fs.unlinkSync(socketPath);
      } catch {}
      server.once('error', reject);
      // Bind the socket privately before transferring ownership to the registered user.
      const previousMask = process.umask(0o077);
      try {
        server.listen(socketPath, () => {
          server.removeListener('error', reject);
          try {
            if (typeof process.getuid === 'function' && process.getuid() === 0 && Number.isInteger(socketUid) && socketUid >= 0) {
              fs.chownSync(socketPath, socketUid, Number.isInteger(socketGid) && socketGid >= 0 ? socketGid : 0);
            }
            fs.chmodSync(socketPath, 0o600);
          } catch (error) { server.close(); reject(error); return; }
          resolve(server);
        });
      } finally { process.umask(previousMask); }
    });
  }

  async function close() {
    if (starting && !activeSession) { starting.cancelled = true; await starting.done.catch(() => {}); }
    if (activeSession) {
      activeSession.stoppedByCommand = true;
      await teardownSession(activeSession, 'daemon-shutdown');
    }
    await new Promise(resolve => server.close(() => resolve()));
    try {
      if (fs.existsSync(socketPath)) fs.unlinkSync(socketPath);
    } catch {}
  }

  return { server, listen, close, getActiveSession: () => activeSession };
}

if (require.main === module) {
  const daemon = createHelperServer();
  daemon.listen().catch(err => {
    process.stderr.write(`hoppii-vpn-helper failed to start: ${err.message}\n`);
    process.exit(1);
  });
  const shutdown = () => {
    daemon.close().finally(() => process.exit(0));
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

module.exports = {
  HELPER_VERSION,
  NODE_PATH,
  OPENFORTIVPN_PATH,
  trustedExecutable,
  ALLOWED_HOST,
  ALLOWED_PORT,
  MOODLE_HOST,
  MOODLE_PORT,
  SPLIT_SUBNET,
  SPLIT_RESOLVER_PATH,
  SPLIT_RESOLVER_HEADER,
  UNIVERSITY_DNS_SERVERS,
  DEFAULT_SOCKET_PATH,
  DEFAULT_MAX_SESSION_MS,
  formatConfig,
  sanitizeLogLine,
  isGatewayHangupLog,
  classifySessionExit,
  validateStartRequest,
  parseScutilPppServiceIds,
  createHelperServer,
};
