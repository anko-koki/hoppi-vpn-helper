const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const { EventEmitter } = require('node:events');
const { execFileSync } = require('node:child_process');

const {
  HELPER_VERSION,
  NODE_PATH,
  OPENFORTIVPN_PATH,
  SPLIT_RESOLVER_HEADER,
  validateStartRequest,
  isGatewayHangupLog,
  classifySessionExit,
  createHelperServer,
  trustedExecutable,
} = require('../src/vpn-helper-daemon.cjs');
const {
  buildHelperPlist,
  buildInstallShellScript,
  buildUninstallShellScript,
  sendSingleCommand,
  createVpnHelperClient,
  findNodeBinary,
} = require('../src/vpn-helper-client.cjs');
const { runVpnControl } = require('../src/vpn-control.cjs');

const VALID_CERT = 'a'.repeat(64);
const FIXTURE_USER = 'sample-user';
const FIXTURE_PASSWORD = 'fixture-password';

test('validateStartRequest enforces strict host, port, 64-hex trustedCert, and server-owned cleanup', () => {
  const ok = validateStartRequest({
    host: 'sslvpn.hosei.ac.jp',
    port: 443,
    username: FIXTURE_USER,
    password: FIXTURE_PASSWORD,
    trustedCert: VALID_CERT.toUpperCase(),
    cleanupPids: [],
    cleanupScdServiceIds: [],
  });
  assert.equal(ok.ok, true);
  assert.equal(ok.value.trustedCert, VALID_CERT);
  assert.equal(ok.value.owner, 'client');
  assert.equal(ok.value.mode, 'split');

  const badCases = [
    { host: 'evil.example.com', port: 443, username: FIXTURE_USER, password: FIXTURE_PASSWORD, trustedCert: VALID_CERT },
    { host: 'sslvpn.hosei.ac.jp', port: 8443, username: FIXTURE_USER, password: FIXTURE_PASSWORD, trustedCert: VALID_CERT },
    { host: 'sslvpn.hosei.ac.jp', port: 443, username: FIXTURE_USER, password: FIXTURE_PASSWORD, trustedCert: 'not-hex' },
    { host: 'sslvpn.hosei.ac.jp', port: 443, username: FIXTURE_USER, password: FIXTURE_PASSWORD, trustedCert: 'a'.repeat(63) },
    { host: 'sslvpn.hosei.ac.jp', port: 443, username: FIXTURE_USER + '\nbar', password: FIXTURE_PASSWORD, trustedCert: VALID_CERT },
    { host: 'sslvpn.hosei.ac.jp', port: 443, username: FIXTURE_USER, password: FIXTURE_PASSWORD + '\nbar', trustedCert: VALID_CERT },
    { host: 'sslvpn.hosei.ac.jp', port: 443, username: FIXTURE_USER, password: FIXTURE_PASSWORD, trustedCert: VALID_CERT, cleanupPids: [1234] },
    { host: 'sslvpn.hosei.ac.jp', port: 443, username: FIXTURE_USER, password: FIXTURE_PASSWORD, trustedCert: VALID_CERT, cleanupScdServiceIds: ['ABC-123_def'] },
    { host: 'sslvpn.hosei.ac.jp', port: 443, username: FIXTURE_USER, password: FIXTURE_PASSWORD, trustedCert: VALID_CERT, mode: 'invalid' },
  ];
  for (const c of badCases) {
    assert.equal(validateStartRequest(c).ok, false);
  }
});

test('helper daemon NDJSON socket handles status, start, stop, log redaction, and single-session lock', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hoppi-helper-test-'));
  const socketPath = path.join(dir, 'helper.sock');
  const resolverPath = path.join(dir, 'resolver-hosei.ac.jp');
  const scutilInputs = [];
  const killed = [];
  let sessionStarted = false;
  let pppAlive = true;

  const daemon = createHelperServer({
    socketPath,
    splitResolverPath: resolverPath,
    findBinary: () => '/opt/homebrew/bin/openfortivpn',
    wait: async () => {},
    execFile: (bin, args, opts) => {
      if (bin === '/usr/bin/mkfifo') return '';
      if (bin === '/usr/sbin/scutil' && args.includes('--dns')) return 'resolver #1\n  nameserver[0] : 192.168.2.1\n';
      if (bin === '/usr/sbin/scutil') {
        const input = opts?.input || '';
        scutilInputs.push(input);
        if (input.includes('show State:/Network/Service/NEW-SESSION-UUID/PPP')) return 'pid : 55555\n';
        if (input.includes('show State:/Network/Service/UNRELATED-OTHER/PPP')) return 'pid : 22222\n';
        if (input.includes('list State:/Network/Service/.*/PPP')) {
          return sessionStarted
            ? '  subKey [0] = State:/Network/Service/EXISTING-VPN/PPP\n  subKey [1] = State:/Network/Service/NEW-SESSION-UUID/PPP\n  subKey [2] = State:/Network/Service/UNRELATED-OTHER/PPP\n'
            : '  subKey [0] = State:/Network/Service/EXISTING-VPN/PPP\n';
        }
        return '';
      }
      if (bin === '/usr/bin/pgrep') return '55555\n';
      if (bin === '/sbin/ifconfig') return pppAlive ? 'lo0 en0 ppp0\n' : 'lo0 en0\n';
      return '';
    },
    createWriteStream: () => {
      const w = new EventEmitter();
      w.end = () => { setImmediate(() => w.emit('finish')); };
      w.destroy = () => {};
      return w;
    },
    spawnProc: () => {
      sessionStarted = true;
      const child = new EventEmitter();
      child.pid = 44444;
      child.stdout = new EventEmitter();
      child.stderr = new EventEmitter();
      setImmediate(() => {
        child.stdout.emit('data', Buffer.from('INFO:   Connected to gateway.\nINFO:   password=super-secret-pw\nINFO:   Tunnel is up and running.\n'));
      });
      return child;
    },
    pidAlive: pid => (pid === 44444 ? !killed.some(k => k.pid === 44444) : pid === 55555 ? !killed.some(k => k.pid === 55555) : false),
    identifyProcess: pid => pid ? 'fixture process ' + pid : '',
    killPid: (pid, sig) => {
      killed.push({ pid, sig });
      if (pid === 55555) pppAlive = false;
    },
  });

  await daemon.listen();
  try {
    const client = createVpnHelperClient({ socketPath, existsSync: () => true });
    const st = await client.getStatus();
    assert.equal(st.running, true);
    assert.equal(st.version, HELPER_VERSION);
    assert.equal(st.needsUpdate, false);

    // Unknown command returns UNKNOWN_COMMAND
    const unknown = await sendSingleCommand(socketPath, { type: 'exec', cmd: 'whoami' });
    assert.equal(unknown.type, 'error');
    assert.equal(unknown.code, 'UNKNOWN_COMMAND');

    const logs = [];
    let startedSeen = false;
    let exitedCode = null;
    const handle = client.launch({
      params: {
        host: 'sslvpn.hosei.ac.jp',
        port: 443,
        username: FIXTURE_USER,
        password: 'super-secret-pw',
        trustedCert: VALID_CERT,
      },
      onStarted: () => { startedSeen = true; },
      onLog: line => logs.push(line),
      onExit: ({ code }) => { exitedCode = code; },
    });

    await new Promise(r => setTimeout(r, 80));
    assert.equal(startedSeen, true);
    assert.ok(logs.some(l => l.includes('Tunnel is up and running.')));
    assert.ok(logs.every(l => !l.includes('super-secret-pw')));

    // Concurrent second session must be rejected
    const second = await sendSingleCommand(socketPath, {
      type: 'start',
      host: 'sslvpn.hosei.ac.jp',
      port: 443,
      username: FIXTURE_USER,
      password: 'super-secret-pw',
      trustedCert: VALID_CERT,
    });
    assert.equal(second.type, 'error');
    assert.equal(second.code, 'SESSION_ACTIVE');

    await handle.stop();
    assert.equal(exitedCode, 0);

    // Verify openfortivpn (44444) and child pppd (55555) received SIGTERM
    assert.ok(killed.some(k => k.pid === 44444 && k.sig === 'SIGTERM'));
    assert.ok(killed.some(k => k.pid === 55555 && k.sig === 'SIGTERM'));

    // Verify ONLY NEW-SESSION-UUID was removed from SCDynamicStore, NEVER EXISTING-VPN
    const removeCmds = scutilInputs.filter(s => s.includes('remove State:/Network/Service/')).join('\n');
    assert.match(removeCmds, /NEW-SESSION-UUID\/DNS/);
    assert.match(removeCmds, /NEW-SESSION-UUID\/PPP/);
    assert.doesNotMatch(removeCmds, /EXISTING-VPN|UNRELATED-OTHER/);
  } finally {
    await daemon.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('simultaneous VPN starts reserve one slot and a stop cancels startup before spawning', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hoppi-start-race-'));
  const socketPath = path.join(dir, 'vpn.sock');
  let finishLookup;
  const lookup = new Promise(resolve => { finishLookup = resolve; });
  let spawns = 0;
  const daemon = createHelperServer({
    socketPath,
    splitResolverPath: path.join(dir, 'resolver-hosei.ac.jp'),
    findBinary: () => lookup,
    spawnProc: () => { spawns++; throw new Error('unexpected spawn'); },
  });
  const request = {
    type: 'start',
    host: 'sslvpn.hosei.ac.jp',
    port: 443,
    username: FIXTURE_USER,
    password: FIXTURE_PASSWORD,
    trustedCert: VALID_CERT,
  };
  await daemon.listen();
  try {
    const first = sendSingleCommand(socketPath, request);
    for (let i = 0; i < 30; i++) {
      if ((await sendSingleCommand(socketPath, { type: 'status' })).state === 'connecting') break;
    }
    assert.equal((await sendSingleCommand(socketPath, request)).code, 'SESSION_ACTIVE');
    const socket = net.createConnection(socketPath);
    const stop = new Promise((resolve, reject) => {
      socket.once('error', reject);
      socket.once('data', data => { socket.end(); resolve(JSON.parse(data)); });
    });
    socket.write(JSON.stringify({ type: 'stop' }) + '\n' + JSON.stringify({ type: 'status' }) + '\n');
    assert.equal((await stop).state, 'connecting');
    finishLookup('/fixture/openfortivpn');
    assert.equal((await first).code, 'START_CANCELLED');
    assert.equal(spawns, 0);
    assert.equal((await sendSingleCommand(socketPath, { type: 'status' })).state, 'disconnected');
  } finally {
    finishLookup(null);
    await daemon.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('privileged executables must be regular, root-owned files under trusted directories', () => {
  const stat = (type, uid = 0, mode = 0o755) => ({
    uid,
    mode,
    isFile: () => type === 'file',
    isDirectory: () => type === 'dir',
  });
  const trusted = file => trustedExecutable(file, { lstat: p => stat(p === file ? 'file' : 'dir') });
  assert.equal(findNodeBinary({ trust: trusted }), NODE_PATH);
  assert.equal(findNodeBinary({ trust: p => p !== OPENFORTIVPN_PATH }), null);
  assert.equal(trustedExecutable(NODE_PATH, {
    lstat: p => stat(p === NODE_PATH ? 'file' : 'dir', p === path.dirname(NODE_PATH) ? 501 : 0),
  }), false);
  assert.equal(trustedExecutable(NODE_PATH, {
    lstat: p => stat(p === NODE_PATH ? 'link' : 'dir'),
  }), false);
  assert.equal(trustedExecutable(NODE_PATH, {
    lstat: p => stat(p === NODE_PATH ? 'file' : 'dir', 0, p === path.dirname(NODE_PATH) ? 0o775 : 0o755),
  }), false);
  assert.equal(trustedExecutable('relative/node'), false);
});

test('plist and install/uninstall scripts are valid XML and shell with root:wheel ownership', () => {
  const plist = buildHelperPlist({
    nodePath: NODE_PATH,
    uid: 501,
    gid: 20,
  });
  assert.match(plist, /<string>local\.hoppiidesk\.vpn-helper<\/string>/);
  assert.match(plist, /<string>\/Library\/Application Support\/Hoppi VPN\/runtime\/node<\/string>/);
  assert.match(plist, /<string>\/var\/run\/hoppii-vpn-helper\.sock<\/string>/);
  assert.match(plist, /<key>HOPPI_VPN_SOCKET_UID<\/key><string>501<\/string>/);
  assert.match(plist, /<key>KeepAlive<\/key><true\/>/);

  const installScript = buildInstallShellScript({
    sourcePath: '/tmp/vpn-helper-daemon.cjs',
    plistContent: plist,
    runtimeCheckPath: path.join(__dirname, '../common.sh'),
  });
  assert.match(installScript, /\/usr\/sbin\/chown root:wheel/);
  assert.match(installScript, /launchctl bootstrap system/);
  assert.match(installScript, /\. .*common\.sh/);
  assert.match(installScript, /check_runtime/);
  execFileSync('/bin/sh', ['-n'], { input: installScript, stdio: ['pipe', 'pipe', 'pipe'] });

  const uninstallScript = buildUninstallShellScript({});
  assert.match(uninstallScript, /launchctl bootout/);
  execFileSync('/bin/sh', ['-n'], { input: uninstallScript, stdio: ['pipe', 'pipe', 'pipe'] });

  // Shipped 1.2.4 scripts must parse under /bin/bash and install with root:wheel.
  for (const file of ['common.sh', 'install.sh', 'uninstall.sh', 'build.sh']) {
    execFileSync('/bin/bash', ['-n', path.join(__dirname, '..', file)], { stdio: ['ignore', 'pipe', 'pipe'] });
  }
  const installSource = fs.readFileSync(path.join(__dirname, '../install.sh'), 'utf8');
  assert.match(installSource, /install -o root -g wheel -m 0644/);
  assert.match(installSource, /--update/);
  const commonSource = fs.readFileSync(path.join(__dirname, '../common.sh'), 'utf8');
  assert.match(commonSource, /runtime_dir="\/Library\/Application Support\/Hoppi VPN\/runtime"/);
  assert.match(commonSource, /check_trusted_path/);
});

test('standalone control CLI starts, reports status, and stops through the helper protocol with mocks', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hoppi-helper-persist-'));
  const socketPath = path.join(dir, 'helper.sock');
  const resolverPath = path.join(dir, 'resolver-hosei.ac.jp');
  let childAlive = true;

  const daemon = createHelperServer({
    socketPath,
    splitResolverPath: resolverPath,
    findBinary: () => '/opt/homebrew/bin/openfortivpn',
    probeMoodle: async () => true,
    wait: async () => {},
    execFile: (bin, args, opts) => {
      if (bin === '/usr/bin/mkfifo') return '';
      if (bin === '/usr/sbin/scutil' && args.includes('--dns')) return 'resolver #1\n  nameserver[0] : 192.168.2.1\n';
      if (bin === '/usr/sbin/scutil' && opts?.input?.includes('list State:/Network/Service/.*/PPP')) return '  no keys.\n';
      if (bin === '/sbin/ifconfig') return 'lo0 en0\n';
      return '';
    },
    createWriteStream: () => {
      const w = new EventEmitter();
      w.end = () => { setImmediate(() => w.emit('finish')); };
      w.destroy = () => {};
      return w;
    },
    spawnProc: () => {
      const child = new EventEmitter();
      child.pid = 77777;
      child.stdout = new EventEmitter();
      child.stderr = new EventEmitter();
      setImmediate(() => {
        child.stdout.emit('data', Buffer.from('INFO:   Tunnel is up and running.\n'));
      });
      return child;
    },
    pidAlive: pid => pid === 77777 && childAlive,
    identifyProcess: pid => pid ? 'fixture process ' + pid : '',
    killPid: pid => { if (pid === 77777) childAlive = false; },
  });

  await daemon.listen();
  try {
    const pinPath = path.join(dir, 'trusted-cert.txt');
    fs.writeFileSync(pinPath, VALID_CERT + '\n');
    const responses = [];
    let keychainReads = 0;
    const options = {
      socketPath,
      pinPath,
      keychain: {
        read: async () => {
          keychainReads++;
          return { username: FIXTURE_USER, password: FIXTURE_PASSWORD };
        },
      },
      output: { write: line => responses.push(JSON.parse(line)) },
      verifyPin: async pin => assert.equal(pin, VALID_CERT),
    };
    await runVpnControl(['status'], options);
    assert.equal(responses.at(-1).state, 'disconnected');
    await assert.rejects(runVpnControl(['start'], {
      ...options,
      verifyPin: async () => { throw new Error('pin mismatch'); },
    }), /pin mismatch/);
    assert.equal(keychainReads, 0);
    await runVpnControl(['start'], options);
    assert.equal(responses.at(-1).type, 'started');
    await new Promise(r => setTimeout(r, 40));

    // A restarted client or menu bar app queries status and sees authoritative 'connected' state.
    const client = createVpnHelperClient({ socketPath, existsSync: () => true });
    const st = await client.getStatus();
    assert.equal(st.running, true);
    assert.equal(st.activeSession, true);
    assert.equal(st.state, 'connected');
    assert.equal(st.owner, 'hoppi-vpn-cli');
    assert.equal(st.moodleReachable, true);
    assert.ok(st.recentLogs.some(l => l.includes('Tunnel is up and running.')));

    // Explicit stop terminates cleanly.
    await runVpnControl(['stop'], options);
    assert.equal(responses.at(-1).type, 'stopped');
    assert.equal(keychainReads, 1);
    assert.doesNotMatch(JSON.stringify(responses), new RegExp(FIXTURE_PASSWORD));
    const afterStop = await client.getStatus();
    assert.equal(afterStop.activeSession, false);
    assert.equal(afterStop.state, 'disconnected');
  } finally {
    await daemon.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('helper daemon configures split-tunnel route and resolver on tunnel-up and removes both on stop', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hoppi-helper-split-'));
  const socketPath = path.join(dir, 'helper.sock');
  const resolverPath = path.join(dir, 'resolver-hosei.ac.jp');
  const routeCalls = [];
  let childAlive = true;
  let spawned = false;

  const daemon = createHelperServer({
    socketPath,
    splitResolverPath: resolverPath,
    findBinary: () => '/opt/homebrew/bin/openfortivpn',
    probeMoodle: async () => true,
    wait: async () => {},
    execFile: (bin, args) => {
      if (bin === '/usr/bin/mkfifo') return '';
      if (bin === '/sbin/ifconfig') return spawned ? 'lo0 en0 ppp0\n' : 'lo0 en0\n';
      if (bin === '/sbin/route') {
        routeCalls.push(args.join(' '));
        if (args.includes('get')) return '   route to: 133.25.160.175\n    gateway: 192.168.2.1\n';
        return '';
      }
      if (bin === '/usr/sbin/scutil') return '  no keys.\n';
      return '';
    },
    createWriteStream: () => {
      const w = new EventEmitter();
      w.end = () => { setImmediate(() => w.emit('finish')); };
      w.destroy = () => {};
      return w;
    },
    spawnProc: () => {
      spawned = true;
      const child = new EventEmitter();
      child.pid = 88888;
      child.stdout = new EventEmitter();
      child.stderr = new EventEmitter();
      setImmediate(() => {
        child.stdout.emit('data', Buffer.from('INFO:   Tunnel is up and running.\n'));
      });
      return child;
    },
    pidAlive: pid => pid === 88888 && childAlive,
    identifyProcess: pid => pid ? 'fixture process ' + pid : '',
    killPid: pid => { if (pid === 88888) childAlive = false; },
  });

  await daemon.listen();
  try {
    const client = createVpnHelperClient({ socketPath, existsSync: () => true });
    await sendSingleCommand(socketPath, {
      type: 'start',
      host: 'sslvpn.hosei.ac.jp',
      port: 443,
      username: FIXTURE_USER,
      password: FIXTURE_PASSWORD,
      trustedCert: VALID_CERT,
      mode: 'split',
    });
    await new Promise(r => setTimeout(r, 50));

    // While connected: resolver file exists with university DNS, gateway host route and 133.25.0.0/16 route added.
    assert.equal(fs.existsSync(resolverPath), true);
    const resolverContent = fs.readFileSync(resolverPath, 'utf8');
    assert.match(resolverContent, /nameserver 133\.25\.252\.10/);
    assert.match(resolverContent, /nameserver 133\.25\.242\.141/);
    assert.ok(routeCalls.some(c => c.includes('add -host 133.25.160.175 192.168.2.1')));
    assert.ok(routeCalls.some(c => c.includes('add -net 133.25.0.0/16 -interface ppp0')));

    // On stop: resolver file removed and split route deleted.
    await client.sendStop();
    assert.equal(fs.existsSync(resolverPath), false);
    assert.ok(routeCalls.some(c => c.includes('delete -net 133.25.0.0/16')));
    assert.ok(routeCalls.some(c => c.includes('delete -host 133.25.160.175')));
  } finally {
    await daemon.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('helper daemon polls cleanup propagation delay without false error, reports specific remaining items on timeout, and stop is idempotent', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hoppi-helper-poll-'));
  const socketPath = path.join(dir, 'helper.sock');
  const resolverPath = path.join(dir, 'resolver-hosei.ac.jp');
  let childAlive = false;
  let dnsChecksAfterStop = 0;
  let dnsClearAtCheck = 4; // Simulate macOS scutil --dns lag for 3 checks before clearing.
  let persistPpp = false;

  const daemon = createHelperServer({
    socketPath,
    splitResolverPath: resolverPath,
    cleanupTimeoutMs: 2500,
    cleanupPollMs: 250,
    findBinary: () => '/opt/homebrew/bin/openfortivpn',
    probeMoodle: async () => true,
    wait: async () => {},
    execFile: (bin, args) => {
      if (bin === '/usr/bin/mkfifo') return '';
      if (bin === '/sbin/ifconfig') return (childAlive || persistPpp) ? 'lo0 en0 ppp0\n' : 'lo0 en0\n';
      if (bin === '/usr/sbin/scutil' && args.includes('--dns')) {
        if (!childAlive && dnsChecksAfterStop < dnsClearAtCheck) {
          dnsChecksAfterStop++;
          return 'resolver #2\n  domain : hosei.ac.jp\n  nameserver[0] : 133.25.252.10\n';
        }
        return 'resolver #1\n  nameserver[0] : 192.168.2.1\n';
      }
      if (bin === '/usr/sbin/scutil') return '  no keys.\n';
      if (bin === '/sbin/route' && args.includes('delete')) {
        // Simulate partial non-fatal route delete error.
        throw new Error('not in table');
      }
      return '';
    },
    createWriteStream: () => {
      const w = new EventEmitter();
      w.end = () => { setImmediate(() => w.emit('finish')); };
      w.destroy = () => {};
      return w;
    },
    spawnProc: () => {
      childAlive = true;
      const child = new EventEmitter();
      child.pid = 90001;
      child.stdout = new EventEmitter();
      child.stderr = new EventEmitter();
      setImmediate(() => {
        child.stdout.emit('data', Buffer.from('INFO:   Tunnel is up and running.\n'));
      });
      return child;
    },
    pidAlive: pid => pid === 90001 && childAlive,
    identifyProcess: pid => pid ? 'fixture process ' + pid : '',
    killPid: pid => { if (pid === 90001) childAlive = false; },
  });

  await daemon.listen();
  try {
    const client = createVpnHelperClient({ socketPath, existsSync: () => true });

    // 1. Idempotent stop when no session is running succeeds cleanly.
    const idleStop = await client.sendStop();
    assert.equal(idleStop.type, 'stopped');
    assert.equal(idleStop.ok, true);
    assert.equal(idleStop.wasRunning, false);
    assert.equal(idleStop.state, 'disconnected');

    // 2. Start & stop with delayed scutil --dns propagation + non-fatal route delete throw -> polls until clean.
    await sendSingleCommand(socketPath, {
      type: 'start',
      host: 'sslvpn.hosei.ac.jp',
      port: 443,
      username: FIXTURE_USER,
      password: FIXTURE_PASSWORD,
      trustedCert: VALID_CERT,
      mode: 'split',
    });
    await new Promise(r => setTimeout(r, 40));
    const stopRes1 = await client.sendStop();
    assert.equal(stopRes1.ok, true);
    assert.equal(stopRes1.wasRunning, true);
    assert.equal(stopRes1.state, 'disconnected');
    assert.equal(dnsChecksAfterStop, 4);
    const st1 = await client.getStatus();
    assert.equal(st1.state, 'disconnected');
    assert.equal(st1.lastError, null);

    // 3. When ppp0 genuinely persists past timeout -> error specifies ONLY ppp (ppp0), not dns/resolver.
    dnsChecksAfterStop = 999;
    await sendSingleCommand(socketPath, {
      type: 'start',
      host: 'sslvpn.hosei.ac.jp',
      port: 443,
      username: FIXTURE_USER,
      password: FIXTURE_PASSWORD,
      trustedCert: VALID_CERT,
      mode: 'split',
    });
    persistPpp = true;
    await new Promise(r => setTimeout(r, 40));
    const stopRes2 = await client.sendStop();
    assert.equal(stopRes2.ok, true);
    assert.equal(stopRes2.state, 'error');
    const st2 = await client.getStatus();
    assert.equal(st2.state, 'error');
    assert.match(st2.lastError, /ppp \(ppp0\)/);
    assert.doesNotMatch(st2.lastError, /大学DNS/);
    assert.doesNotMatch(st2.lastError, /resolver/);
    assert.ok(st2.recentLogs.some(l => l.includes('Cleanup incomplete') && l.includes('ppp (ppp0)')));

    // 4. Subsequent idempotent stop when idle clears the stale error state cleanly.
    persistPpp = false;
    const clearStop = await client.sendStop();
    assert.equal(clearStop.ok, true);
    assert.equal(clearStop.wasRunning, false);
    assert.equal(clearStop.state, 'disconnected');
  } finally {
    await daemon.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('split DNS resolver safely replaces stale managed file, refuses symlinks and unmanaged files, and selects only newly created ppp interface', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hoppi-helper-split-safe-'));
  const socketPath = path.join(dir, 'helper.sock');
  const resolverPath = path.join(dir, 'resolver-hosei.ac.jp');
  const symlinkTarget = path.join(dir, 'outside-target.txt');
  fs.writeFileSync(symlinkTarget, 'DO NOT TOUCH\n', 'utf8');

  const routeCalls = [];
  let childAlive = false;
  let extraPpp = '';

  const daemon = createHelperServer({
    socketPath,
    splitResolverPath: resolverPath,
    cleanupTimeoutMs: 500,
    cleanupPollMs: 50,
    findBinary: () => '/opt/homebrew/bin/openfortivpn',
    probeMoodle: async () => true,
    wait: async () => {},
    execFile: (bin, args) => {
      if (bin === '/usr/bin/mkfifo') return '';
      if (bin === '/sbin/ifconfig') {
        // Pre-existing unrelated ppp0 is always present; our session creates ppp1 when alive.
        return childAlive && extraPpp ? `lo0 en0 ppp0 ${extraPpp}\n` : 'lo0 en0 ppp0\n';
      }
      if (bin === '/sbin/route') {
        routeCalls.push(args.join(' '));
        if (args.includes('get')) return '   route to: 133.25.160.175\n    gateway: 192.168.2.1\n';
        return '';
      }
      if (bin === '/usr/sbin/scutil') return '  no keys.\n';
      return '';
    },
    createWriteStream: () => {
      const w = new EventEmitter();
      w.end = () => { setImmediate(() => w.emit('finish')); };
      w.destroy = () => {};
      return w;
    },
    spawnProc: () => {
      childAlive = true;
      const child = new EventEmitter();
      child.pid = 91001;
      child.stdout = new EventEmitter();
      child.stderr = new EventEmitter();
      setImmediate(() => {
        child.stdout.emit('data', Buffer.from('INFO:   Tunnel is up and running.\n'));
      });
      return child;
    },
    pidAlive: pid => pid === 91001 && childAlive,
    identifyProcess: pid => pid ? 'fixture process ' + pid : '',
    killPid: pid => { if (pid === 91001) childAlive = false; },
  });

  await daemon.listen();
  try {
    const client = createVpnHelperClient({ socketPath, existsSync: () => true });
    const startReq = {
      type: 'start',
      host: 'sslvpn.hosei.ac.jp',
      port: 443,
      username: FIXTURE_USER,
      password: FIXTURE_PASSWORD,
      trustedCert: VALID_CERT,
      mode: 'split',
    };

    // 1. Stale managed resolver file + pre-existing ppp0 + newly created ppp1.
    fs.writeFileSync(resolverPath, `${SPLIT_RESOLVER_HEADER} stale\nnameserver 133.25.252.10\n`, 'utf8');
    extraPpp = 'ppp1';
    await sendSingleCommand(socketPath, startReq);
    await new Promise(r => setTimeout(r, 40));
    assert.ok(routeCalls.some(c => c.includes('add -net 133.25.0.0/16 -interface ppp1')));
    assert.ok(!routeCalls.some(c => c.includes('-interface ppp0')));
    assert.match(fs.readFileSync(resolverPath, 'utf8'), /auto-removed on disconnect/);
    const stop1 = await client.sendStop();
    assert.equal(stop1.state, 'disconnected');
    assert.equal(fs.existsSync(resolverPath), false);

    // 2. Symlink at resolverPath must NOT be overwritten or deleted.
    fs.symlinkSync(symlinkTarget, resolverPath);
    await sendSingleCommand(socketPath, startReq);
    await new Promise(r => setTimeout(r, 40));
    assert.equal(fs.lstatSync(resolverPath).isSymbolicLink(), true);
    assert.equal(fs.readFileSync(symlinkTarget, 'utf8'), 'DO NOT TOUCH\n');
    const stop2 = await client.sendStop();
    assert.equal(stop2.state, 'disconnected');
    assert.equal(fs.lstatSync(resolverPath).isSymbolicLink(), true);
    assert.equal(fs.readFileSync(symlinkTarget, 'utf8'), 'DO NOT TOUCH\n');
    fs.unlinkSync(resolverPath);

    // 3. Unmanaged regular file at resolverPath must NOT be overwritten or deleted.
    fs.writeFileSync(resolverPath, '# Custom user resolver\nnameserver 1.1.1.1\n', 'utf8');
    await sendSingleCommand(socketPath, startReq);
    await new Promise(r => setTimeout(r, 40));
    assert.equal(fs.readFileSync(resolverPath, 'utf8'), '# Custom user resolver\nnameserver 1.1.1.1\n');
    const stop3 = await client.sendStop();
    assert.equal(stop3.state, 'disconnected');
    assert.equal(fs.readFileSync(resolverPath, 'utf8'), '# Custom user resolver\nnameserver 1.1.1.1\n');
    fs.unlinkSync(resolverPath);

    // 4. If no new ppp interface appears (only pre-existing ppp0), do not hijack ppp0.
    routeCalls.length = 0;
    extraPpp = '';
    await sendSingleCommand(socketPath, startReq);
    await new Promise(r => setTimeout(r, 40));
    assert.ok(!routeCalls.some(c => c.includes('-interface ppp0')));
    assert.equal(fs.existsSync(resolverPath), false);
    const stop4 = await client.sendStop();
    assert.equal(stop4.state, 'disconnected');
  } finally {
    await daemon.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('classifySessionExit distinguishes userRequested, post-UP idleTimeout/gatewayClosed, and pre-UP error', () => {
  assert.equal(isGatewayHangupLog('ERROR:  pppd: The link was terminated by the modem hanging up.'), true);
  assert.equal(isGatewayHangupLog('Modem hangup'), true);
  assert.equal(isGatewayHangupLog('Hangup (SIGHUP)'), true);
  assert.equal(isGatewayHangupLog('INFO:   Logged out.'), true);
  assert.equal(isGatewayHangupLog('ERROR:  Could not authenticate to gateway.'), false);

  // 1. Local stop request -> userRequested.
  assert.deepEqual(
    classifySessionExit({
      reachedUp: true,
      stoppedByCommand: true,
      reason: 'stop-command',
      exitCode: 0,
      logs: ['INFO:   Tunnel is up and running.', 'INFO:   Logged out.'],
      lastErrorLine: null,
    }),
    { state: 'disconnected', disconnectReason: 'userRequested', lastError: null }
  );

  // 2. Post-UP gateway hangup (pppd modem hanging up) -> idleTimeout, not error.
  assert.deepEqual(
    classifySessionExit({
      reachedUp: true,
      stoppedByCommand: false,
      reason: 'process-exit',
      exitCode: 16,
      logs: [
        'INFO:   Tunnel is up and running.',
        'Hangup (SIGHUP)',
        'Modem hangup',
        'ERROR:  pppd: The link was terminated by the modem hanging up.',
      ],
      lastErrorLine: 'ERROR:  pppd: The link was terminated by the modem hanging up.',
    }),
    { state: 'disconnected', disconnectReason: 'idleTimeout', lastError: null }
  );

  // 3. Post-UP unexpected close without hangup pattern -> gatewayClosed, not error.
  assert.deepEqual(
    classifySessionExit({
      reachedUp: true,
      stoppedByCommand: false,
      reason: 'process-exit',
      exitCode: 1,
      logs: ['INFO:   Tunnel is up and running.', 'ERROR:  pppd: exit code 1'],
      lastErrorLine: 'ERROR:  pppd: exit code 1',
    }),
    { state: 'disconnected', disconnectReason: 'gatewayClosed', lastError: null }
  );

  // 4. Pre-UP failure (auth/TLS/gateway error) -> error with meaningful lastError.
  assert.deepEqual(
    classifySessionExit({
      reachedUp: false,
      stoppedByCommand: false,
      reason: 'process-exit',
      exitCode: 1,
      logs: ['INFO:   Connected to gateway.', 'ERROR:  Could not authenticate to gateway (Please check your credentials).'],
      lastErrorLine: 'ERROR:  Could not authenticate to gateway (Please check your credentials).',
    }),
    {
      state: 'error',
      disconnectReason: null,
      lastError: 'ERROR:  Could not authenticate to gateway (Please check your credentials).',
    }
  );
});

test('helper daemon classifies post-UP modem hangup as idleTimeout (preserving raw recentLogs) and pre-UP auth failure as error', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hoppi-helper-classify-'));
  const socketPath = path.join(dir, 'helper.sock');
  const resolverPath = path.join(dir, 'resolver-hosei.ac.jp');
  let childSeq = 0;
  let currentChild = null;

  const daemon = createHelperServer({
    socketPath,
    splitResolverPath: resolverPath,
    findBinary: () => '/opt/homebrew/bin/openfortivpn',
    probeMoodle: async () => true,
    wait: async () => {},
    execFile: (bin, args) => {
      if (bin === '/usr/bin/mkfifo') return '';
      if (bin === '/sbin/ifconfig') return 'lo0 en0\n';
      if (bin === '/usr/sbin/scutil' && args.includes('--dns')) return 'resolver #1\n  nameserver[0] : 192.168.2.1\n';
      if (bin === '/usr/sbin/scutil') return '  no keys.\n';
      return '';
    },
    createWriteStream: () => {
      const w = new EventEmitter();
      w.end = () => { setImmediate(() => w.emit('finish')); };
      w.destroy = () => {};
      return w;
    },
    spawnProc: () => {
      childSeq++;
      const child = new EventEmitter();
      child.pid = 91000 + childSeq;
      child.stdout = new EventEmitter();
      child.stderr = new EventEmitter();
      currentChild = child;
      return child;
    },
    pidAlive: () => false,
    identifyProcess: pid => pid ? 'fixture process ' + pid : '',
    killPid: () => {},
  });

  await daemon.listen();
  try {
    const client = createVpnHelperClient({ socketPath, existsSync: () => true });

    // Scenario A: UP reached, then gateway idle hangup with ERROR line & exit code 16.
    await sendSingleCommand(socketPath, {
      type: 'start',
      host: 'sslvpn.hosei.ac.jp',
      port: 443,
      username: FIXTURE_USER,
      password: FIXTURE_PASSWORD,
      trustedCert: VALID_CERT,
      mode: 'split',
    });
    await new Promise(r => setTimeout(r, 20));
    currentChild.stdout.emit('data', Buffer.from('INFO:   Tunnel is up and running.\n'));
    await new Promise(r => setTimeout(r, 20));
    currentChild.stderr.emit('data', Buffer.from('ERROR:  pppd: The link was terminated by the modem hanging up.\nINFO:   Logged out.\n'));
    currentChild.emit('close', 16);
    await new Promise(r => setTimeout(r, 40));

    const stIdle = await client.getStatus();
    assert.equal(stIdle.state, 'disconnected');
    assert.equal(stIdle.lastDisconnectReason, 'idleTimeout');
    assert.equal(stIdle.lastError, null);
    assert.ok(typeof stIdle.lastSessionEndedAt === 'string' && stIdle.lastSessionEndedAt.length > 0);
    assert.ok(typeof stIdle.lastSessionDurationSec === 'number' && stIdle.lastSessionDurationSec >= 0);
    assert.ok(stIdle.recentLogs.some(l => l.includes('modem hanging up')));

    // Scenario B: Failure BEFORE UP (auth failure) -> state=error with lastError preserved.
    await sendSingleCommand(socketPath, {
      type: 'start',
      host: 'sslvpn.hosei.ac.jp',
      port: 443,
      username: FIXTURE_USER,
      password: 'wrong-password',
      trustedCert: VALID_CERT,
      mode: 'split',
    });
    await new Promise(r => setTimeout(r, 20));
    currentChild.stderr.emit('data', Buffer.from('ERROR:  Could not authenticate to gateway (Please check your credentials).\n'));
    currentChild.emit('close', 1);
    await new Promise(r => setTimeout(r, 40));

    const stErr = await client.getStatus();
    assert.equal(stErr.state, 'error');
    assert.equal(stErr.lastDisconnectReason, null);
    assert.match(stErr.lastError, /Could not authenticate to gateway/);

    // Scenario C: User-requested stop after UP -> userRequested.
    await sendSingleCommand(socketPath, {
      type: 'start',
      host: 'sslvpn.hosei.ac.jp',
      port: 443,
      username: FIXTURE_USER,
      password: FIXTURE_PASSWORD,
      trustedCert: VALID_CERT,
      mode: 'split',
    });
    await new Promise(r => setTimeout(r, 20));
    currentChild.stdout.emit('data', Buffer.from('INFO:   Tunnel is up and running.\n'));
    await new Promise(r => setTimeout(r, 20));
    await client.sendStop();
    const stUser = await client.getStatus();
    assert.equal(stUser.state, 'disconnected');
    assert.equal(stUser.lastDisconnectReason, 'userRequested');
    assert.equal(stUser.lastError, null);
  } finally {
    await daemon.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
