/**
 * 12 — Integration tests for v2.2–v2.4 features + 2FA TOTP / Backup codes
 * Covers: Social Account Linking, Session Management + Device Trust,
 * Password Strength Meter, Email OTP Login, Admin User Management, and 2FA.
 */
const { describe, it, before, after } = require('./tiny-test');
const assert = require('assert');
const mongoose = require('mongoose');
const nodemailer = require('nodemailer');
const { authenticator } = require('otplib');
const { buildApp, startApp, stopApp, req } = require('./helpers');

let server;
let app;
const sentEmails = [];

describe('12-v22-v24-features', () => {
  before(async () => {
    const origCreateTransport = nodemailer.createTransport;
    nodemailer.createTransport = () => ({
      sendMail: async (opts) => {
        sentEmails.push(opts);
        return { messageId: 'stub-' + sentEmails.length };
      },
    });

    app = buildApp({
      features: {
        emailVerification: false,
        loginAlerts: false,
        rateLimit: false,
        auditLogs: true,
        twoFactor: true,
        socialAccountLinking: true,
        sessionManagement: true,
        passwordStrengthMeter: true,
        emailOtp: true,
        adminPanel: true,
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

  it('social account linking: link and unlink provider', async () => {
    await req('POST', '/register', { name: 'Link User', email: 'link@example.com', password: 'Strong@Pass1' });
    const login = await req('POST', '/login', { email: 'link@example.com', password: 'Strong@Pass1' });
    const token = login.body.accessToken;

    const link = await req('POST', '/accounts/link', { provider: 'github', providerId: 'gh-12345' }, {
      Authorization: `Bearer ${token}`,
    });
    assert.strictEqual(link.status, 200);
    assert.strictEqual(link.body.user.password, undefined);
    assert.strictEqual(link.body.user.linkedAccounts.length, 1);

    const unlink = await req('DELETE', '/github/unlink', undefined, {
      Authorization: `Bearer ${token}`,
    });
    assert.strictEqual(unlink.status, 200);

    const User = mongoose.model('User');
    const updated = await User.findOne({ email: 'link@example.com' });
    assert.strictEqual(updated.linkedAccounts.length, 0, 'linkedAccount must actually be removed');
  });

  it('session management: list sessions, trust device, revoke session', async () => {
    const login = await req('POST', '/login', { email: 'link@example.com', password: 'Strong@Pass1' });
    const token = login.body.accessToken;

    const list = await req('GET', '/profile/sessions', undefined, {
      Authorization: `Bearer ${token}`,
    });
    assert.strictEqual(list.status, 200);
    assert.ok(list.body.sessions.length >= 1, 'login should create at least one session');
    const sid = list.body.sessions[0].sessionId;

    const trust = await req('POST', `/${sid}/trust`, { ttlDays: 14 }, {
      Authorization: `Bearer ${token}`,
    });
    assert.strictEqual(trust.status, 200, `trust failed: ${JSON.stringify(trust.body)}`);
    assert.ok(trust.body.deviceId);

    const revoke = await req('DELETE', `/sessions/${sid}`, undefined, {
      Authorization: `Bearer ${token}`,
    });
    assert.strictEqual(revoke.status, 200, `revoke failed: ${JSON.stringify(revoke.body)}`);

    const listAfter = await req('GET', '/profile/sessions', undefined, {
      Authorization: `Bearer ${token}`,
    });
    assert.strictEqual(listAfter.body.sessions.some((s) => s.sessionId === sid), false);
  });

  it('password strength meter evaluates passwords without crashing on GET', async () => {
    const missing = await req('GET', '/password-strength');
    assert.strictEqual(missing.status, 400);

    const weak = await req('GET', '/password-strength?password=password');
    assert.strictEqual(weak.status, 200);
    assert.strictEqual(weak.body.score, 0);

    const strong = await req('GET', '/password-strength?password=C0mpl3x!Str0ngPass');
    assert.strictEqual(strong.status, 200);
    assert.ok(strong.body.score >= 3);
  });

  it('email OTP login requests and verifies 6-digit code', async () => {
    await req('POST', '/register', { name: 'Otp User', email: 'otp@example.com', password: 'Strong@Pass1' });
    const reqOtp = await req('POST', '/auth/otp/request', { email: 'otp@example.com' });
    assert.strictEqual(reqOtp.status, 200);

    const mail = sentEmails[sentEmails.length - 1];
    const code = mail.text.match(/(\d{6})/)[1];

    const bad = await req('POST', '/auth/otp/verify', { email: 'otp@example.com', code: '000000' });
    assert.strictEqual(bad.status, 401);

    const ok = await req('POST', '/auth/otp/verify', { email: 'otp@example.com', code });
    assert.strictEqual(ok.status, 200);
    assert.ok(ok.body.accessToken);
    assert.strictEqual(ok.body.user.password, undefined);

    // Single-use
    const replay = await req('POST', '/auth/otp/verify', { email: 'otp@example.com', code });
    assert.strictEqual(replay.status, 401);
  });

  it('2FA TOTP and single-use backup codes work end-to-end', async () => {
    await req('POST', '/register', { name: 'MFA User', email: 'mfa@example.com', password: 'Strong@Pass1' });
    const User = mongoose.model('User');
    const user = await User.findOne({ email: 'mfa@example.com' });
    const { secret } = await app.mfaService.generateSecret(user.email, 'Crafta');
    user.twoFactorSecret = secret;
    user.twoFactorEnabled = true;
    await user.save();

    const backupCodes = await app.authService.generateBackupCodes(user._id, app.mfaService);
    assert.strictEqual(backupCodes.length, 10);

    const step1 = await req('POST', '/login', { email: 'mfa@example.com', password: 'Strong@Pass1' });
    assert.strictEqual(step1.status, 200);
    assert.strictEqual(step1.body.requires2FA, true);

    const totp = authenticator.generate(secret);
    const step2 = await req('POST', '/2fa', { userId: String(user._id), code: totp });
    assert.strictEqual(step2.status, 200);
    assert.ok(step2.body.accessToken);
    assert.strictEqual(step2.body.user.twoFactorSecret, undefined);

    // Backup code single-use
    const bcStep = await req('POST', '/2fa', { userId: String(user._id), code: backupCodes[0] });
    assert.strictEqual(bcStep.status, 200);
    const bcReplay = await req('POST', '/2fa', { userId: String(user._id), code: backupCodes[0] });
    assert.strictEqual(bcReplay.status, 401, 'used backup code must not work twice');
  });

  it('admin panel lists, bans/unbans, changes role, and deletes users', async () => {
    await req('POST', '/register', { name: 'Admin', email: 'superadmin@example.com', password: 'Strong@Pass1' });
    await req('POST', '/register', { name: 'Target', email: 'target@example.com', password: 'Strong@Pass1' });
    const User = mongoose.model('User');
    await User.findOneAndUpdate({ email: 'superadmin@example.com' }, { role: 'admin' });
    const target = await User.findOne({ email: 'target@example.com' });

    const adminLogin = await req('POST', '/login', { email: 'superadmin@example.com', password: 'Strong@Pass1' });
    const adminToken = adminLogin.body.accessToken;

    const list = await req('GET', '/admin/users?search=target', undefined, { Authorization: `Bearer ${adminToken}` });
    assert.strictEqual(list.status, 200);
    assert.strictEqual(list.body.users.length, 1);

    const ban = await req('POST', `/admin/users/${target._id}/ban`, { reason: 'abuse' }, { Authorization: `Bearer ${adminToken}` });
    assert.strictEqual(ban.status, 200);

    const bannedLogin = await req('POST', '/login', { email: 'target@example.com', password: 'Strong@Pass1' });
    assert.strictEqual(bannedLogin.status, 403);

    const unban = await req('POST', `/admin/users/${target._id}/unban`, {}, { Authorization: `Bearer ${adminToken}` });
    assert.strictEqual(unban.status, 200);

    const rolePatch = await req('PATCH', `/admin/users/${target._id}/role`, { role: 'moderator' }, { Authorization: `Bearer ${adminToken}` });
    assert.strictEqual(rolePatch.status, 200);
    assert.strictEqual(rolePatch.body.user.role, 'moderator');

    const AuditLog = mongoose.model('AuditLog');
    const roleAudit = await AuditLog.findOne({ userId: target._id, action: 'role_changed' });
    assert.ok(roleAudit, 'role_changed audit event must be persisted');

    const del = await req('DELETE', `/admin/users/${target._id}`, undefined, { Authorization: `Bearer ${adminToken}` });
    assert.strictEqual(del.status, 200);
  });
});
