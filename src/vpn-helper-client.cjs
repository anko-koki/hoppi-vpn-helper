const net = require('node:net');
const fs = require('node:fs');
const path = require('node:path');
const { spawn, execFileSync } = require('node:child_process');
const { HELPER_VERSION, DEFAULT_SOCKET_PATH } = require('./vpn-helper-daemon.cjs');

const HELPER_LABEL = 'local.hoppiidesk.vpn-helper';
const HELPER_DIR = '/usr/local/lib/hoppii-vpn-helper';
const HELPER_PATH = `${HELPER_DIR}/helper.cjs`;
const HELPER_PLIST_PATH = `/Library/LaunchDaemons/${HELPER_LABEL}.plist`;
const HELPER_LOG_PATH = '/var/log/hoppii-vpn-helper.log';
const NODE_CANDIDATES = [
  '/opt/homebrew/bin/node',
  '/usr/local/bin/node',
  '/usr/bin/node',
];

function shellQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

function appleScriptString(value) {
  return `"${String(value)
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n')}"`;
}

function findNodeBinary({ existsSync = fs.existsSync, which = null } = {}) {
  for (const candidate of NODE_CANDIDATES) {
    if (existsSync(candidate)) return candidate;
  }
  try {
    const out = which
      ? which('node')
      : execFileSync('/usr/bin/which', ['node'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
    if (out && existsSync(out)) return out;
  } catch {}
  return null;
}

function xmlEscape(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function buildHelperPlist({
  label = HELPER_LABEL,
  nodePath,
  helperPath = HELPER_PATH,
  socketPath = DEFAULT_SOCKET_PATH,
  logPath = HELPER_LOG_PATH,
  uid,
  gid,
}) {
  if (!nodePath) throw new Error('Node.js 実行ファイルが見つかりません。');
  if (!Number.isInteger(uid) || uid < 0) throw new Error('ユーザーIDを確認できません。');
  if (!Number.isInteger(gid) || gid < 0) throw new Error('グループIDを確認できません。');
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0">',
    '<dict>',
    `  <key>Label</key><string>${xmlEscape(label)}</string>`,
    '  <key>ProgramArguments</key>',
    '  <array>',
    `    <string>${xmlEscape(nodePath)}</string>`,
    `    <string>${xmlEscape(helperPath)}</string>`,
    '  </array>',
    '  <key>EnvironmentVariables</key>',
    '  <dict>',
    `    <key>HOPPI_VPN_SOCKET_PATH</key><string>${xmlEscape(socketPath)}</string>`,
    `    <key>HOPPI_VPN_SOCKET_UID</key><string>${uid}</string>`,
    `    <key>HOPPI_VPN_SOCKET_GID</key><string>${gid}</string>`,
    '  </dict>',
    '  <key>RunAtLoad</key><true/>',
    '  <key>KeepAlive</key><true/>',
    `  <key>StandardErrorPath</key><string>${xmlEscape(logPath)}</string>`,
    '</dict>',
    '</plist>',
    '',
  ].join('\n');
}

function buildInstallShellScript({
  sourcePath,
  helperDir = HELPER_DIR,
  helperPath = HELPER_PATH,
  plistPath = HELPER_PLIST_PATH,
  plistContent,
  label = HELPER_LABEL,
}) {
  const plistB64 = Buffer.from(plistContent, 'utf8').toString('base64');
  return [
    'set -e',
    `/bin/mkdir -p ${shellQuote(helperDir)}`,
    `/usr/sbin/chown root:wheel ${shellQuote(helperDir)}`,
    `/bin/chmod 0755 ${shellQuote(helperDir)}`,
    `/bin/cp ${shellQuote(sourcePath)} ${shellQuote(helperPath)}`,
    `/usr/sbin/chown root:wheel ${shellQuote(helperPath)}`,
    `/bin/chmod 0755 ${shellQuote(helperPath)}`,
    `printf %s ${shellQuote(plistB64)} | /usr/bin/base64 -d > ${shellQuote(plistPath)}`,
    `/usr/sbin/chown root:wheel ${shellQuote(plistPath)}`,
    `/bin/chmod 0644 ${shellQuote(plistPath)}`,
    `/bin/launchctl bootout ${shellQuote(`system/${label}`)} 2>/dev/null || true`,
    `/bin/launchctl bootstrap system ${shellQuote(plistPath)}`,
    `/bin/launchctl kickstart -k ${shellQuote(`system/${label}`)}`,
  ].join('\n');
}

function buildUninstallShellScript({
  helperDir = HELPER_DIR,
  plistPath = HELPER_PLIST_PATH,
  socketPath = DEFAULT_SOCKET_PATH,
  label = HELPER_LABEL,
}) {
  return [
    `/bin/launchctl bootout ${shellQuote(`system/${label}`)} 2>/dev/null || true`,
    `/bin/rm -f ${shellQuote(plistPath)} ${shellQuote(socketPath)}`,
    `/bin/rm -rf ${shellQuote(helperDir)}`,
  ].join('\n');
}

function runElevatedShell(shellScript, { spawnProc = spawn } = {}) {
  return new Promise((resolve, reject) => {
    const appleScript = `do shell script ${appleScriptString(shellScript)} with administrator privileges\n`;
    const child = spawnProc('/usr/bin/osascript', ['-'], { stdio: ['pipe', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout?.on('data', d => { stdout += d.toString('utf8'); });
    child.stderr?.on('data', d => { stderr += d.toString('utf8'); });
    child.on('error', err => reject(err));
    child.on('close', code => {
      if (code === 0) return resolve({ ok: true, stdout });
      if (/User canceled|cancelled|\(-128\)/i.test(stderr)) {
        const err = new Error('管理者権限の認証がキャンセルされました。');
        err.code = 'ELEVATION_CANCELLED';
        return reject(err);
      }
      reject(new Error(`管理者操作に失敗しました（終了コード ${code}）: ${stderr.trim() || '詳細不明'}`));
    });
    child.stdin?.on('error', () => {});
    child.stdin?.end(appleScript);
  });
}

function sendSingleCommand(socketPath, payload, { timeoutMs = 2000, accept = () => true } = {}) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let buffer = '';
    const socket = net.createConnection(socketPath);
    const finish = (err, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { socket.destroy(); } catch {}
      if (err) reject(err);
      else resolve(value);
    };
    const timer = setTimeout(() => finish(new Error('ヘルパー応答がタイムアウトしました。')), timeoutMs);
    timer.unref?.();

    socket.once('error', err => finish(err));
    socket.setEncoding('utf8');
    socket.on('connect', () => {
      socket.write(`${JSON.stringify(payload)}\n`);
    });
    socket.on('data', chunk => {
      buffer += chunk;
      for (let idx = buffer.indexOf('\n'); idx >= 0; idx = buffer.indexOf('\n')) {
        const line = buffer.slice(0, idx);
        buffer = buffer.slice(idx + 1);
        try {
          const message = JSON.parse(line);
          if (accept(message)) return finish(null, message);
        } catch (err) {
          return finish(err);
        }
      }
      if (buffer.length > 65536) finish(new Error('ヘルパー応答が大きすぎます。'));
    });
    socket.on('close', () => {
      if (!settled) finish(new Error('ヘルパー接続が閉じられました。'));
    });
  });
}

function createVpnHelperClient({
  socketPath = DEFAULT_SOCKET_PATH,
  sourcePath = path.join(__dirname, 'vpn-helper-daemon.cjs'),
  helperDir = HELPER_DIR,
  helperPath = HELPER_PATH,
  plistPath = HELPER_PLIST_PATH,
  label = HELPER_LABEL,
  existsSync = fs.existsSync,
  findNode = () => findNodeBinary({ existsSync }),
  spawnProc = spawn,
  getUid = () => (typeof process.getuid === 'function' ? process.getuid() : -1),
  getGid = () => (typeof process.getgid === 'function' ? process.getgid() : -1),
} = {}) {
  async function getStatus() {
    const installed = existsSync(plistPath) && existsSync(helperPath);
    const nodePath = findNode();
    try {
      const res = await sendSingleCommand(socketPath, { type: 'status' }, { timeoutMs: 1200 });
      const version = res?.version || null;
      const needsUpdate = !version || version !== HELPER_VERSION;
      return {
        installed: true,
        running: true,
        version,
        expectedVersion: HELPER_VERSION,
        needsUpdate,
        state: res?.state || (res?.running ? 'connected' : 'disconnected'),
        activeSession: !!res?.running,
        owner: res?.owner || null,
        startedAt: res?.startedAt || null,
        moodleReachable: res?.moodleReachable ?? null,
        lastError: res?.lastError || null,
        lastDisconnectReason: res?.lastDisconnectReason || null,
        lastSessionEndedAt: res?.lastSessionEndedAt || null,
        lastSessionDurationSec: typeof res?.lastSessionDurationSec === 'number' ? res.lastSessionDurationSec : null,
        recentLogs: Array.isArray(res?.recentLogs) ? res.recentLogs : [],
        nodePath,
        socketPath,
      };
    } catch {
      return {
        installed,
        running: false,
        version: null,
        expectedVersion: HELPER_VERSION,
        needsUpdate: installed,
        state: 'disconnected',
        activeSession: false,
        owner: null,
        startedAt: null,
        moodleReachable: null,
        lastError: null,
        lastDisconnectReason: null,
        lastSessionEndedAt: null,
        lastSessionDurationSec: null,
        recentLogs: [],
        nodePath,
        socketPath,
      };
    }
  }

  async function install() {
    const nodePath = findNode();
    if (!nodePath) {
      throw new Error('Node.js が見つかりません。Homebrew で `brew install node` を実行してからヘルパーをインストールしてください。');
    }
    const uid = getUid();
    const gid = getGid();
    const plistContent = buildHelperPlist({ label, nodePath, helperPath, socketPath, uid, gid });
    const script = buildInstallShellScript({ sourcePath, helperDir, helperPath, plistPath, plistContent, label });
    await runElevatedShell(script, { spawnProc });
    // Wait briefly for launchd to bind the Unix domain socket.
    for (let i = 0; i < 15; i++) {
      const st = await getStatus();
      if (st.running && !st.needsUpdate) return st;
      await new Promise(r => setTimeout(r, 200));
    }
    return getStatus();
  }

  async function uninstall() {
    const script = buildUninstallShellScript({ helperDir, plistPath, socketPath, label });
    await runElevatedShell(script, { spawnProc });
    return getStatus();
  }

  function launch({
    params,
    cleanupPids = [],
    cleanupScdServiceIds = [],
    onLog = () => {},
    onStarted = () => {},
    onExit = () => {},
    stopTimeoutMs = 20000,
  }) {
    const socket = net.createConnection(socketPath);
    let closed = false;
    let buffer = '';
    let exitCode = null;
    let lastError = '';

    const finishExit = (code, stderr = '') => {
      if (closed) return;
      closed = true;
      exitCode = code;
      try { socket.destroy(); } catch {}
      onExit({ code, stderr });
    };

    socket.on('connect', () => {
      socket.write(`${JSON.stringify({
        type: 'start',
        host: params.host,
        port: params.port,
        username: params.username,
        password: params.password,
        trustedCert: params.trustedCert,
        mode: params.mode || 'split',
        owner: params.owner || 'hoppi-desk',
        cleanupPids,
        cleanupScdServiceIds,
      })}\n`);
    });

    socket.on('data', chunk => {
      buffer += chunk.toString('utf8');
      const lines = buffer.split('\n');
      buffer = lines.pop() || '';
      for (const raw of lines) {
        const trimmed = raw.trim();
        if (!trimmed) continue;
        let msg;
        try { msg = JSON.parse(trimmed); } catch { continue; }
        if (msg.type === 'log' && msg.line) {
          onLog(msg.line);
        } else if (msg.type === 'started') {
          onStarted();
        } else if (msg.type === 'error') {
          lastError = msg.message || 'ヘルパーエラー';
          onLog(`ERROR:  ${lastError}`);
          finishExit(1, lastError);
        } else if (msg.type === 'exit') {
          finishExit(typeof msg.code === 'number' ? msg.code : 0, lastError);
        }
      }
    });

    socket.on('error', err => {
      lastError = err.message;
      finishExit(1, err.message);
    });

    socket.on('close', () => {
      if (!closed) {
        finishExit(exitCode ?? 1, lastError);
      }
    });

    return {
      isAlive: () => !closed,
      stop: async () => {
        if (closed) return;
        try {
          if (!socket.destroyed && socket.writable) {
            socket.write(`${JSON.stringify({ type: 'stop' })}\n`);
          } else {
            await sendSingleCommand(socketPath, { type: 'stop' }, { timeoutMs: stopTimeoutMs });
          }
        } catch {}
        await new Promise(resolve => {
          if (closed) return resolve();
          const t = setTimeout(() => {
            try { socket.destroy(); } catch {}
            resolve();
          }, stopTimeoutMs);
          t.unref?.();
          socket.once('close', () => { clearTimeout(t); resolve(); });
        });
      },
    };
  }

  return {
    getStatus,
    install,
    uninstall,
    launch,
    sendStop: () => sendSingleCommand(socketPath, { type: 'stop' }, { timeoutMs: 20000 }),
  };
}

module.exports = {
  HELPER_VERSION,
  HELPER_LABEL,
  HELPER_DIR,
  HELPER_PATH,
  HELPER_PLIST_PATH,
  DEFAULT_SOCKET_PATH,
  findNodeBinary,
  buildHelperPlist,
  buildInstallShellScript,
  buildUninstallShellScript,
  sendSingleCommand,
  createVpnHelperClient,
};
