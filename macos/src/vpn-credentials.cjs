#!/usr/bin/env node

const { createInterface } = require('node:readline');
const { Writable } = require('node:stream');
const { createVpnKeychain } = require('./vpn-keychain.cjs');

const USAGE = '使い方: vpn-credentials.cjs {set|status|delete}';

function prompt(questions, input, output) {
  if (!input.isTTY || !output.isTTY) {
    throw new Error('資格情報の登録・削除には対話型のターミナルが必要です。');
  }
  return new Promise((resolve, reject) => {
    let hidden = questions[0].hidden;
    const answers = [];
    const terminalOutput = new Writable({
      write(chunk, encoding, callback) {
        if (hidden) callback();
        else output.write(chunk, encoding, callback);
      },
    });
    Object.defineProperty(terminalOutput, 'columns', { get: () => output.columns });
    const rl = createInterface({ input, output: terminalOutput, terminal: true, historySize: 0 });
    const stop = () => rl.close();
    const showQuestion = () => {
      const { text } = questions[answers.length];
      rl.setPrompt(hidden ? '' : text);
      if (hidden) output.write(text);
      else rl.prompt();
    };

    rl.on('close', () => {
      process.removeListener('SIGTERM', stop);
      process.removeListener('SIGHUP', stop);
      if (hidden) output.write('\n');
      if (answers.length === questions.length) resolve(answers);
      else reject(new Error('操作を中止しました。'));
    });
    rl.on('SIGINT', stop);
    process.once('SIGTERM', stop);
    process.once('SIGHUP', stop);
    rl.on('line', answer => {
      answers.push(answer);
      if (answers.length === questions.length) {
        stop();
      } else {
        hidden = questions[answers.length].hidden;
        showQuestion();
      }
    });
    showQuestion();
  });
}

async function runCredentialsCli(args, {
  input = process.stdin,
  output = process.stdout,
  error = process.stderr,
  keychain = createVpnKeychain(),
  ask = questions => prompt(questions, input, output),
} = {}) {
  if (args.length === 1 && ['-h', '--help'].includes(args[0])) {
    output.write(`${USAGE}\n`);
    return 0;
  }
  if (args.length !== 1 || !['set', 'status', 'delete'].includes(args[0])) {
    error.write(`${USAGE}\n`);
    return 1;
  }

  if (args[0] === 'set') {
    const [username, password] = await ask([
      { text: '統合認証ID: ', hidden: false },
      { text: 'パスワード: ', hidden: true },
    ]);
    await keychain.save({ username, password });
    output.write('VPN資格情報を登録しました。\n');
  } else if (args[0] === 'status') {
    const username = await keychain.account();
    output.write(username
      ? `登録済み (アカウント: ${JSON.stringify(username)})\n`
      : '未登録\n');
  } else {
    const [answer] = await ask([{ text: 'VPN資格情報を削除しますか？ [y/N] ', hidden: false }]);
    if (/^y(?:es)?$/i.test(answer.trim())) {
      await keychain.remove();
      output.write('VPN資格情報を削除しました。\n');
    } else {
      output.write('削除を取り消しました。\n');
    }
  }
  return 0;
}

if (require.main === module) {
  runCredentialsCli(process.argv.slice(2)).then(code => {
    process.exitCode = code;
  }).catch(err => {
    process.stderr.write(`${err.message}\n`);
    process.exitCode = 1;
  });
}

module.exports = { runCredentialsCli };
