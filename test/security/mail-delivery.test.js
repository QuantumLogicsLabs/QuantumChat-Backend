// The API must never tell a user an email was sent when it was not, and must
// not write single-use sign-in links to production logs. Emails go to a fake
// SMTP server on localhost, so nothing leaves this machine.
import assert from 'node:assert/strict';
import net from 'node:net';
import { after, before, beforeEach, test } from 'node:test';
import { login, registerUser, startTestServer } from '../helpers/testServer.js';

let ctx;
let smtp;
let alice;

function startFakeSmtp() {
  const inbox = [];
  const state = { rejectLogin: false };
  const server = net.createServer((socket) => {
    let buffer = '';
    let inBody = false;
    let mail = { to: [], body: '' };
    socket.on('error', () => {});
    socket.write('220 fake ESMTP\r\n');
    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      let end;
      while ((end = buffer.indexOf('\r\n')) !== -1) {
        const line = buffer.slice(0, end);
        buffer = buffer.slice(end + 2);
        if (inBody) {
          if (line === '.') {
            inBody = false;
            inbox.push(mail);
            mail = { to: [], body: '' };
            socket.write('250 OK\r\n');
          } else {
            mail.body += `${line}\n`;
          }
          continue;
        }
        const verb = line.split(' ')[0].toUpperCase();
        if (verb === 'EHLO') socket.write('250-fake\r\n250 AUTH PLAIN\r\n');
        else if (verb === 'AUTH') socket.write(state.rejectLogin ? '535 Bad credentials\r\n' : '235 OK\r\n');
        else if (verb === 'DATA') {
          inBody = true;
          socket.write('354 Go ahead\r\n');
        } else if (verb === 'QUIT') socket.end('221 Bye\r\n');
        else {
          if (verb === 'RCPT') mail.to.push(line.match(/<(.+?)>/)[1]);
          socket.write('250 OK\r\n');
        }
      }
    });
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      resolve({ inbox, state, port: server.address().port, stop: () => new Promise((r) => server.close(r)) });
    });
  });
}

/** Undo quoted-printable, then pull the `token` out of the link in the email. */
function tokenFrom(mail) {
  const text = mail.body
    .replace(/=\n/g, '')
    .replace(/=([0-9A-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
  return text.match(/[?&]token=([\w-]+)/)[1];
}

async function post(path, body, token) {
  const res = await fetch(`${ctx.base}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...(token && { Authorization: `Bearer ${token}` }) },
    body: JSON.stringify(body || {}),
  });
  return { status: res.status, body: await res.json() };
}

function useSmtp(on) {
  for (const key of ['SMTP_HOST', 'SMTP_PORT', 'SMTP_USER', 'SMTP_PASS', 'SMTP_SECURE', 'SMTP_FROM']) {
    delete process.env[key];
  }
  if (!on) return;
  process.env.SMTP_HOST = '127.0.0.1';
  process.env.SMTP_PORT = String(smtp.port);
  process.env.SMTP_USER = 'mailer@example.com';
  process.env.SMTP_PASS = 'not-a-real-password';
}

/** Runs `fn` as if deployed, collecting everything written to the console. */
async function inProduction(fn) {
  const logs = [];
  const originals = {};
  for (const m of ['log', 'warn', 'error']) {
    originals[m] = console[m];
    console[m] = (...args) => logs.push(args.join(' '));
  }
  process.env.NODE_ENV = 'production';
  try {
    await fn();
  } finally {
    process.env.NODE_ENV = 'test';
    Object.assign(console, originals);
  }
  return logs.join('\n');
}

before(async () => {
  delete process.env.EXPOSE_EMAIL_LINKS;
  useSmtp(false);
  ctx = await startTestServer();
  smtp = await startFakeSmtp();
  alice = await registerUser(ctx.base, `alice_mail_${Date.now()}`);
});

after(async () => {
  useSmtp(false);
  await smtp.stop();
  await ctx.stop();
});

beforeEach(() => {
  smtp.inbox.length = 0;
  smtp.state.rejectLogin = false;
});

test('production without SMTP says the email was not sent', async () => {
  useSmtp(false);
  const logs = await inProduction(async () => {
    const known = await post('/auth/forgot-password', { email: alice.user.email });
    const unknown = await post('/auth/forgot-password', { email: 'nobody@example.com' });
    assert.equal(known.status, 503);
    assert.match(known.body.error, /nothing was sent/);
    assert.deepEqual(known, unknown, 'the answer must not reveal which emails have accounts');

    const resend = await post('/auth/resend-verification', null, alice.token);
    assert.equal(resend.status, 503);
    assert.equal(resend.body.success, false);

    const health = await fetch(`${ctx.base}/health`).then((r) => r.json());
    assert.equal(health.data.mailConfigured, false);
  });
  assert.doesNotMatch(logs, /token=/, 'sign-in links must not reach production logs');
  assert.ok(!logs.includes(alice.user.email));
});

test('signup still works in production when email is unavailable', async () => {
  useSmtp(false);
  await inProduction(async () => {
    const created = await registerUser(ctx.base, `nomail_${Date.now()}`);
    assert.ok(created.token);
  });
});

test('local development still hands the link back without SMTP', async () => {
  useSmtp(false);
  const res = await post('/auth/forgot-password', { email: alice.user.email });
  assert.equal(res.status, 200);
  assert.match(res.body.data.resetUrl, /reset-password\?token=/);
});

test('with SMTP set, the reset email arrives and its link works', async () => {
  useSmtp(true);
  await inProduction(async () => {
    const res = await post('/auth/forgot-password', { email: alice.user.email });
    assert.equal(res.status, 200);
    assert.match(res.body.data.message, /sent/);
    assert.equal(res.body.data.resetUrl, undefined);
  });
  assert.equal(smtp.inbox.length, 1);
  assert.deepEqual(smtp.inbox[0].to, [alice.user.email]);

  const reset = await post('/auth/reset-password', {
    token: tokenFrom(smtp.inbox[0]),
    newPassword: 'a-brand-new-password',
  });
  assert.equal(reset.status, 200);
  assert.equal((await login(ctx.base, alice.user.email, 'a-brand-new-password')).status, 200);
});

test('with SMTP set, the resent verification email verifies the account', async () => {
  useSmtp(true);
  await inProduction(async () => {
    const res = await post('/auth/resend-verification', null, alice.token);
    assert.equal(res.status, 200);
    assert.match(res.body.data.message, /email sent/);
  });
  assert.deepEqual(smtp.inbox.map((m) => m.to), [[alice.user.email]]);

  const verified = await post('/auth/verify-email', { token: tokenFrom(smtp.inbox[0]) });
  assert.equal(verified.status, 200);
  assert.equal(verified.body.data.user.emailVerified, true);
});

test('a refused SMTP login is reported as not sent, without leaking details', async () => {
  useSmtp(true);
  smtp.state.rejectLogin = true;
  const bob = await registerUser(ctx.base, `bob_mail_${Date.now()}`);
  await inProduction(async () => {
    const res = await post('/auth/resend-verification', null, bob.token);
    assert.equal(res.status, 502);
    assert.match(res.body.error, /couldn't be sent/);
    assert.doesNotMatch(JSON.stringify(res.body), /535|credentials/i);
  });
  assert.equal(smtp.inbox.length, 0);
});
