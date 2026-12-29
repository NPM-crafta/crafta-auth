/**
 * 11 — Security hardening & core flow regression tests
 * Covers CWE-943 operator injection, mass-assignment, secret non-disclosure,
 * account lockout, logout-all persistence, email verification, password reset,
 * and magic link end-to-end.
 */
const { describe, it, before, after } = require('./tiny-test');
const assert = require('assert');
const mongoose = require('mongoose');
const nodemailer = require('nodemailer');
const { buildApp, startApp, stopApp, req } = require('./helpers');

let server;
let app;
const sentEmails = [];

describe('11-security-hardening', () => {
  before(async () => {
    // Capture outgoing emails via nodemailer stub transport
    const origCreateTransport = nodemailer.createTransport;
    nodemailer.createTransport = () => ({
      sendMail: async (opts) => {
        sentEmails.push(opts);
        return { messageId: 'stub-' + sentEmails.length };
      },
    });

    app = buildApp({
      baseUrl: 'http://127.0.0.1:3000',
      maxLoginAttempts: 3,
      features: {
        emailVerification: true,
        loginAlerts: false,
        passwordless: true,
        twoFactor: true,
        rateLimit: false,
        auditLogs: true,
        webhooks: false,
      },
      smtp: {
        host: 'smtp.stub.local',
        port: 587,
        auth: { user: 'u', pass: 'p' },
        from: 'noreply@crafta.test',
      },
    });

    nodemailer.createTransport = origCreateTransport;
    server = await startApp();
  });

  after(async () => {
    await stopApp();
  });

  it('register blocks mass assignment of role and isVerified', async () => {
    const res = await req('POST', '/register', {
      name: 'Mallory',
      email: 'mallory@example.com',
      password: 'Strong@Pass1',
      role: 'admin',
      isVerified: true,
    });
    assert.strictEqual(res.status, 201);

    const User = mongoose.model('User');
    const user = await User.findOne({ email: 'mallory@example.com' }).select('+verificationToken');
    assert.strictEqual(user.role, 'user', 'role must remain user');
    assert.strictEqual(user.isVerified, false, 'isVerified must remain false');
    assert.ok(user.verificationToken, 'verificationToken should be set');

    // Verify email flow
    const verifyRes = await req('GET', `/verify?token=${user.verificationToken}`);
    assert.strictEqual(verifyRes.status, 200);
    const updated = await User.findOne({ email: 'mallory@example.com' });
    assert.strictEqual(updated.isVerified, true);
  });

  it('login and profile responses never leak password hash or refreshTokens', async () => {
    const login = await req('POST', '/login', {
      email: 'mallory@example.com',
      password: 'Strong@Pass1',
    });
    assert.strictEqual(login.status, 200);
    assert.ok(login.body.accessToken);
    assert.ok(login.body.refreshToken);
    assert.strictEqual(login.body.user.password, undefined, 'login must not return password hash');
    assert.strictEqual(login.body.user.refreshTokens, undefined, 'login must not return refreshTokens');

    const profile = await req('PUT', '/profile', { name: 'Mallory Updated' }, {
      Authorization: `Bearer ${login.body.accessToken}`,
    });
    assert.strictEqual(profile.status, 200);
    assert.strictEqual(profile.body.user.password, undefined, 'profile must not return password hash');
    assert.strictEqual(profile.body.user.refreshTokens, undefined, 'profile must not return refreshTokens');
  });

  it('rejects CWE-943 MongoDB query operators across all token and email endpoints', async () => {
    const loginOp = await req('POST', '/login', {
      email: { $ne: null },
      password: { $ne: null },
    });
    assert.strictEqual(loginOp.status, 400);

    const refreshOp = await req('POST', '/refresh-token', { refreshToken: { $ne: null } });
    assert.strictEqual(refreshOp.status, 400);

    const resetOp = await req('POST', '/reset-password', {
      token: { $ne: null },
      newPassword: 'NewStrong@Pass2',
    });
    assert.strictEqual(resetOp.status, 400);

    const verifyOp = await req('GET', '/verify?token[$ne]=x');
    assert.strictEqual(verifyOp.status, 400);

    const magicReqOp = await req('POST', '/auth/magic-link', { email: { $regex: '^m' } });
    assert.strictEqual(magicReqOp.status, 400, `magic link operator must return 400, got ${magicReqOp.status}`);

    const magicVerifyOp = await req('GET', '/auth/magic-link/verify?token[$ne]=x');
    assert.strictEqual(magicVerifyOp.status, 401);

    // Direct service calls must also reject operator objects
    await assert.rejects(() => app.passwordlessService.requestMagicLink({ $regex: '^m' }, 'http://127.0.0.1'));
    await assert.rejects(() => app.passwordlessService.verifyMagicLink({ $ne: null }));
    await assert.rejects(() => app.authService.refreshToken({ $ne: null }));
    await assert.rejects(() => app.authService.resetPassword({ $ne: null }, 'NewStrong@Pass2'));
    await assert.rejects(() => app.authService.verifyEmail({ $ne: null }));
  });

  it('magic link request works for both known and unknown emails without 500 and verifies once', async () => {
    const beforeCount = sentEmails.length;
    const unknown = await req('POST', '/auth/magic-link', { email: 'nobody@example.com' });
    assert.strictEqual(unknown.status, 200);

    const known = await req('POST', '/auth/magic-link', { email: 'mallory@example.com' });
    assert.strictEqual(known.status, 200, `known magic link should return 200, got ${known.status} ${JSON.stringify(known.body)}`);
    assert.strictEqual(sentEmails.length, beforeCount + 1, 'should send magic link email');

    const mail = sentEmails[sentEmails.length - 1];
    assert.ok(mail.text.includes('/auth/magic-link/verify?token='), `link path must target verify endpoint, got: ${mail.text}`);
    const match = mail.text.match(/token=([a-f0-9]+)/);
    assert.ok(match, 'magic link email must contain hex token');

    const verify = await req('GET', `/auth/magic-link/verify?token=${match[1]}`);
    assert.strictEqual(verify.status, 200, `magic link verify failed: ${JSON.stringify(verify.body)}`);
    assert.ok(verify.body.accessToken);
    assert.strictEqual(verify.body.user.password, undefined, 'magic link verify must not leak password hash');

    // Second use must fail
    const reuse = await req('GET', `/auth/magic-link/verify?token=${match[1]}`);
    assert.strictEqual(reuse.status, 401);
  });

  it('forgot-password + reset-password prevents password reuse and revokes refresh tokens', async () => {
    const login = await req('POST', '/login', {
      email: 'mallory@example.com',
      password: 'Strong@Pass1',
    });
    const oldRefresh = login.body.refreshToken;

    const forgot = await req('POST', '/forgot-password', { email: 'mallory@example.com' });
    assert.strictEqual(forgot.status, 200);
    const mail = sentEmails[sentEmails.length - 1];
    const token = mail.text.match(/token=([a-f0-9]+)/)[1];

    const reset = await req('POST', '/reset-password', {
      token,
      newPassword: 'Strong@Pass2',
    });
    assert.strictEqual(reset.status, 200);

    // Old refresh token invalidated
    const refAfter = await req('POST', '/refresh-token', { refreshToken: oldRefresh });
    assert.strictEqual(refAfter.status, 401);

    // Request another reset and try reusing Strong@Pass1
    await req('POST', '/forgot-password', { email: 'mallory@example.com' });
    const token2 = sentEmails[sentEmails.length - 1].text.match(/token=([a-f0-9]+)/)[1];
    const reusePw = await req('POST', '/reset-password', {
      token: token2,
      newPassword: 'Strong@Pass1',
    });
    assert.strictEqual(reusePw.status, 400);
    assert.strictEqual(reusePw.body.code, 'AUTH_PASSWORD_REUSE');
  });

  it('logout-all persists refresh token revocation across requests', async () => {
    const login = await req('POST', '/login', {
      email: 'mallory@example.com',
      password: 'Strong@Pass2',
    });
    assert.strictEqual(login.status, 200);

    const out = await req('POST', '/logout-all', {}, {
      Authorization: `Bearer ${login.body.accessToken}`,
    });
    assert.strictEqual(out.status, 200);

    const ref = await req('POST', '/refresh-token', { refreshToken: login.body.refreshToken });
    assert.strictEqual(ref.status, 401, 'refresh token must be revoked in DB after logout-all');
  });

  it('account lockout enforces AUTH_ACCOUNT_LOCKED after maxLoginAttempts', async () => {
    await req('POST', '/register', {
      name: 'Lock User',
      email: 'lock@example.com',
      password: 'Strong@Pass1',
    });
    for (let i = 0; i < 3; i++) {
      const bad = await req('POST', '/login', { email: 'lock@example.com', password: 'Wrong@Password9' });
      assert.strictEqual(bad.status, 401);
    }
    const locked = await req('POST', '/login', { email: 'lock@example.com', password: 'Strong@Pass1' });
    assert.strictEqual(locked.status, 403, `expected 403 locked, got ${locked.status} ${JSON.stringify(locked.body)}`);
    assert.strictEqual(locked.body.code, 'AUTH_ACCOUNT_LOCKED');
  });
});
