#!/usr/bin/env node

const { readFileSync } = require('node:fs');
const { createHash } = require('node:crypto');
const { join } = require('node:path');
const { connect } = require('node:tls');
const { createVpnKeychain } = require('./vpn-keychain.cjs');
const { DEFAULT_SOCKET_PATH, ALLOWED_HOST, ALLOWED_PORT } = require('./vpn-helper-daemon.cjs');
const { sendSingleCommand } = require('./vpn-helper-client.cjs');

const USAGE = '使い方: vpn-control.cjs {start|stop|status}';

function verifyGatewayPin(expected) {
  return new Promise((resolve, reject) => {
    const socket = connect({
      host: ALLOWED_HOST, port: ALLOWED_PORT, servername: ALLOWED_HOST, rejectUnauthorized: true,
    });
    socket.once('error', reject);
    socket.setTimeout(8000, () => socket.destroy(new Error('ゲートウェイのTLS確認がタイムアウトしました。')));
    socket.once('secureConnect', () => {
      const cert = socket.getPeerCertificate();
      const actual = createHash('sha256').update(cert.raw).digest('hex');
      socket.destroy();
      if (actual === expected.toLowerCase()) resolve();
      else reject(new Error('VPNゲートウェイの証明書ピンが一致しません。配布パッケージを更新してください。'));
    });
  });
}

async function runVpnControl(args, {
  socketPath = DEFAULT_SOCKET_PATH,
  keychain = createVpnKeychain(),
  pinPath = join(__dirname, 'trusted-cert.txt'),
  verifyPin = verifyGatewayPin,
  output = process.stdout,
} = {}) {
  const [type] = args;
  if (args.length === 1 && ['-h', '--help'].includes(type)) {
    output.write(`${USAGE}\n`);
    return;
  }
  if (args.length !== 1 || !['start', 'stop', 'status'].includes(type)) throw new Error(USAGE);

  let response;
  if (type === 'start') {
    const trustedCert = readFileSync(pinPath, 'utf8').trim();
    if (!/^[a-f0-9]{64}$/i.test(trustedCert)) throw new Error('配布パッケージの証明書ピンが不正です。');
    await verifyPin(trustedCert);
    const credentials = await keychain.read();
    if (!credentials) throw new Error('VPN資格情報が未登録です。vpn-credentials.cjs set を実行してください。');
    response = await sendSingleCommand(socketPath, {
      type, host: ALLOWED_HOST, port: ALLOWED_PORT, mode: 'split', owner: 'hoppi-vpn-cli',
      ...credentials, trustedCert,
    }, {
      timeoutMs: 15000,
      accept: message => ['started', 'exit', 'error'].includes(message.type),
    });
    if (response.type === 'exit') throw new Error('接続開始前にVPNが終了しました。status で状態を確認してください。');
  } else {
    response = await sendSingleCommand(socketPath, { type }, { timeoutMs: type === 'stop' ? 30000 : 2500 });
  }
  if (response.type === 'error') throw new Error(response.message || 'VPNヘルパーでエラーが発生しました。');
  if (type === 'stop' && response.lastError) throw new Error(response.lastError);
  output.write(`${JSON.stringify(response)}\n`);
}

if (require.main === module) {
  runVpnControl(process.argv.slice(2)).catch(err => {
    process.stderr.write(`${err.message}\n`);
    process.exitCode = 1;
  });
}

module.exports = { runVpnControl };
