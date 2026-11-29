const { spawn } = require('node:child_process');

const DEFAULT_SERVICE = 'local.hoppiidesk.app.vpn';
const SECURITY_BIN = '/usr/bin/security';

function escapeInteractiveArg(value) {
  const str = String(value);
  if (/[\r\n\0]/.test(str)) {
    throw new Error('資格情報に改行や制御文字は使用できません。');
  }
  return str.replace(/[ \t\\'"]/g, '\\$&');
}

function runSecurity(args, { stdin = null, exec = spawn, bin = SECURITY_BIN, timeoutMs = 15000 } = {}) {
  return new Promise((resolve, reject) => {
    let stdout = '';
    let stderr = '';
    let settled = false;
    const child = exec(bin, args, { stdio: ['pipe', 'pipe', 'pipe'] });
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try { child.kill('SIGTERM'); } catch {}
      reject(new Error('macOS キーチェーンへのアクセスがタイムアウトしました。'));
    }, timeoutMs);
    timer.unref?.();

    const finish = (err, result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) reject(err);
      else resolve(result);
    };

    child.on('error', err => finish(err));
    child.stdout?.on('data', chunk => {
      stdout += chunk.toString('utf8');
      if (stdout.length > 65536) {
        try { child.kill('SIGTERM'); } catch {}
        finish(new Error('キーチェーン応答が長すぎます。'));
      }
    });
    child.stderr?.on('data', chunk => {
      stderr += chunk.toString('utf8');
      if (stderr.length > 65536) stderr = stderr.slice(-16384);
    });
    child.on('close', code => finish(null, { code, stdout, stderr }));
    child.stdin?.on('error', () => {});
    if (stdin !== null) {
      child.stdin?.end(stdin);
    } else {
      child.stdin?.end();
    }
  });
}

function parseAccountFromSecurityOutput(output) {
  return parseSecurityBlob(String(output || '').match(/^\s*"acct"<blob>=(.*)$/m)?.[1]);
}

function parseSecurityBlob(field = '') {
  const hex = field.match(/^0x((?:[0-9a-f]{2})+)(?:\s|$)/i);
  if (hex) return Buffer.from(hex[1], 'hex').toString('utf8');
  if (field.startsWith('"') && field.endsWith('"')) return field.slice(1, -1);
  return '';
}

function createVpnKeychain({
  service = DEFAULT_SERVICE,
  platform = process.platform,
  exec = spawn,
  bin = SECURITY_BIN,
} = {}) {
  function assertMac() {
    if (platform !== 'darwin') {
      throw new Error('VPN資格情報の保存は macOS キーチェーンのみ対応しています。');
    }
  }

  async function save({ username, password } = {}) {
    assertMac();
    const user = typeof username === 'string' ? username.trim() : '';
    const pass = typeof password === 'string' ? password : '';
    if (!user || !pass) {
      throw new Error('統合認証IDとパスワードを入力してください。');
    }
    if (/[\r\n\0]/.test(user) || /[\r\n\0]/.test(pass)) {
      throw new Error('統合認証IDまたはパスワードに使用できない文字が含まれています。');
    }
    const previous = await account();
    // Hex preserves the exact password bytes in security's interactive parser.
    // The command goes through stdin, keeping the password out of argv and files.
    const hexPassword = Buffer.from(pass, 'utf8').toString('hex');
    const command = `add-generic-password -U -s ${escapeInteractiveArg(service)} -a ${escapeInteractiveArg(user)} -X ${hexPassword}\n`;
    const res = await runSecurity(['-i'], { stdin: command, exec, bin });
    if (res.code !== 0 || res.stderr.trim()) {
      throw new Error('macOS キーチェーンへVPN資格情報を保存できませんでした。');
    }
    if (previous && previous !== user) {
      try {
        await remove(previous);
      } catch {
        await remove(user);
        throw new Error('macOS キーチェーンの既存のVPN資格情報を置き換えられませんでした。');
      }
    }
    return { saved: true };
  }

  async function account() {
    assertMac();
    const meta = await runSecurity(['find-generic-password', '-s', service], { exec, bin });
    if (meta.code !== 0) {
      if (meta.code === 44 || /could not be found/i.test(meta.stderr)) return null;
      throw new Error('macOS キーチェーンからVPN資格情報を読み出せませんでした。');
    }
    return parseAccountFromSecurityOutput(meta.stdout) || null;
  }

  async function read() {
    const username = await account();
    if (!username) return null;
    const secret = await runSecurity(['find-generic-password', '-s', service, '-a', username, '-g'], { exec, bin });
    if (secret.code !== 0) {
      if (secret.code === 44 || /could not be found/i.test(secret.stderr)) return null;
      throw new Error('macOS キーチェーンからVPNパスワードを読み出せませんでした。キーチェーンのアクセス許可を確認してください。');
    }
    // -g distinguishes raw text from hex-encoded bytes, unlike -w.
    const password = parseSecurityBlob(secret.stderr.match(/^password: (.*)$/m)?.[1]);
    if (!password) return null;
    return { username, password };
  }

  async function has() {
    if (platform !== 'darwin') return false;
    const meta = await runSecurity(['find-generic-password', '-s', service], { exec, bin });
    return meta.code === 0 && !!parseAccountFromSecurityOutput(meta.stdout);
  }

  async function remove(username) {
    assertMac();
    const args = ['delete-generic-password', '-s', service];
    if (username !== undefined) args.push('-a', username);
    const res = await runSecurity(args, { exec, bin });
    if (res.code !== 0 && res.code !== 44 && !/could not be found/i.test(res.stderr)) {
      throw new Error('macOS キーチェーンからVPN資格情報を削除できませんでした。');
    }
    return { removed: true };
  }

  return { service, save, read, has, account, remove };
}

module.exports = {
  DEFAULT_SERVICE,
  createVpnKeychain,
  parseAccountFromSecurityOutput,
};
