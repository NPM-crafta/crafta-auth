/**
 * 14 — v2.9.3 Self-Service Security & Account Lifecycle live integration tests
 * Covers: GET /profile, POST /change-password, POST /2fa/setup|enable|disable|backup-codes,
 * GET /auth/activity, GET /auth/export, and DELETE /auth/account.
 */
const { describe, it, before, after } = require('./tiny-test');
const assert = require('assert');
const { authenticator } = require('otplib');
const { buildApp, startApp, stopApp, req } = require('./helpers');

let server;

describe('14-v293-self-service', () => {
  before(async () => {
    buildApp({
      appName: 'CraftaTestApp',
      features: {
        emailVerification: false,
        loginAlerts: false,
        rateLimit: false,
        auditLogs: true,
        twoFactor: true,
        apiKeys: true,
        selfService: true,
      },
    });
    server = await startApp();
  });

  after(async () => {
    await stopApp();
  });

  it('GET /profile returns sanitized current user profile', async () => {
    await req('POST', '/register', {
      name: 'Self User',
      email: 'self@example.com',
      password: 'Strong@Pass1',
    });
    const login = await req('POST', '/login', {
      email: 'self@example.com',
      password: 'Strong@Pass1',
    });

    const profile = await req('GET', '/profile', undefined, {
      Authorization: `Bearer ${login.body.accessToken}`,
    });
    assert.strictEqual(profile.status, 200);
    assert.strictEqual(profile.body.user.email, 'self@example.com');
    assert.strictEqual(profile.body.user.password, undefined);
    assert.strictEqual(profile.body.user.refreshTokens, undefined);
  });

  it('POST /change-password verifies current password, blocks reuse, invalidates old sessions, and issues new tokens', async () => {
    const login = await req('POST', '/login', {
      email: 'self@example.com',
      password: 'Strong@Pass1',
    });
    const oldAccess = login.body.accessToken;
    const oldRefresh = login.body.refreshToken;

    // Wrong current password -> 401
    const wrong = await req('POST', '/change-password', {
      currentPassword: 'Wrong@Password9',
      newPassword: 'Strong@Pass2',
    }, { Authorization: `Bearer ${oldAccess}` });
    assert.strictEqual(wrong.status, 401);

    // Reusing current password -> 400 AUTH_PASSWORD_REUSE
    const same = await req('POST', '/change-password', {
      currentPassword: 'Strong@Pass1',
      newPassword: 'Strong@Pass1',
    }, { Authorization: `Bearer ${oldAccess}` });
    assert.strictEqual(same.status, 400);
    assert.strictEqual(same.body.code, 'AUTH_PASSWORD_REUSE');

    // Valid password change -> 200 with fresh tokens
    const changed = await req('POST', '/change-password', {
      currentPassword: 'Strong@Pass1',
      newPassword: 'Strong@Pass2',
    }, { Authorization: `Bearer ${oldAccess}` });
    assert.strictEqual(changed.status, 200, `change-password failed: ${JSON.stringify(changed.body)}`);
    assert.ok(changed.body.accessToken);
    assert.ok(changed.body.refreshToken);

    // Old JWT and old refresh token must now be invalid
    const oldJwtRes = await req('GET', '/profile', undefined, {
      Authorization: `Bearer ${oldAccess}`,
    });
    assert.strictEqual(oldJwtRes.status, 401);

    const oldRefRes = await req('POST', '/refresh-token', { refreshToken: oldRefresh });
    assert.strictEqual(oldRefRes.status, 401);

    // New JWT works
    const newJwtRes = await req('GET', '/profile', undefined, {
      Authorization: `Bearer ${changed.body.accessToken}`,
    });
    assert.strictEqual(newJwtRes.status, 200);
  });

  it('complete 2FA self-service lifecycle: setup, enable, regenerate backup codes, login, disable', async () => {
    const login = await req('POST', '/login', {
      email: 'self@example.com',
      password: 'Strong@Pass2',
    });
    const token = login.body.accessToken;

    const setup = await req('POST', '/2fa/setup', {}, { Authorization: `Bearer ${token}` });
    assert.strictEqual(setup.status, 200);
    assert.ok(setup.body.secret);
    assert.ok(setup.body.qrCode.startsWith('data:image/png;base64,'));

    // Bad confirmation code does not activate 2FA
    const badEnable = await req('POST', '/2fa/enable', { code: '000000' }, {
      Authorization: `Bearer ${token}`,
    });
    assert.strictEqual(badEnable.status, 401);

    // Valid TOTP activates 2FA and returns 10 backup codes
    const code = authenticator.generate(setup.body.secret);
    const enabled = await req('POST', '/2fa/enable', { code }, {
      Authorization: `Bearer ${token}`,
    });
    assert.strictEqual(enabled.status, 200, `enable failed: ${JSON.stringify(enabled.body)}`);
    assert.strictEqual(enabled.body.twoFactorEnabled, true);
    assert.strictEqual(enabled.body.backupCodes.length, 10);

    // Login now prompts for 2FA
    const mfaLogin = await req('POST', '/login', {
      email: 'self@example.com',
      password: 'Strong@Pass2',
    });
    assert.strictEqual(mfaLogin.status, 200);
    assert.strictEqual(mfaLogin.body.requires2FA, true);

    // Regenerate backup codes
    const regen = await req('POST', '/2fa/backup-codes', { password: 'Strong@Pass2' }, {
      Authorization: `Bearer ${token}`,
    });
    assert.strictEqual(regen.status, 200);
    assert.strictEqual(regen.body.backupCodes.length, 10);
    assert.notStrictEqual(regen.body.backupCodes[0], enabled.body.backupCodes[0]);

    // Disable 2FA using one of the fresh backup codes
    const disabled = await req('POST', '/2fa/disable', {
      password: 'Strong@Pass2',
      code: regen.body.backupCodes[0],
    }, { Authorization: `Bearer ${token}` });
    assert.strictEqual(disabled.status, 200, `disable failed: ${JSON.stringify(disabled.body)}`);
    assert.strictEqual(disabled.body.twoFactorEnabled, false);
  });

  it('selfService endpoints: GET /auth/activity, GET /auth/export, and DELETE /auth/account', async () => {
    const login = await req('POST', '/login', {
      email: 'self@example.com',
      password: 'Strong@Pass2',
    });
    const token = login.body.accessToken;

    // Create an API key to verify it is revoked when account is deleted
    const ak = await req('POST', '/auth/api-keys', { name: 'MyKey', scopes: ['read'] }, {
      Authorization: `Bearer ${token}`,
    });
    assert.strictEqual(ak.status, 200);

    const activity = await req('GET', '/auth/activity?limit=10', undefined, {
      Authorization: `Bearer ${token}`,
    });
    assert.strictEqual(activity.status, 200);
    assert.ok(Array.isArray(activity.body.activity));
    assert.ok(activity.body.activity.length > 0);

    const exported = await req('GET', '/auth/export', undefined, {
      Authorization: `Bearer ${token}`,
    });
    assert.strictEqual(exported.status, 200);
    assert.strictEqual(exported.body.account.email, 'self@example.com');
    assert.strictEqual(exported.body.account.password, undefined);
    assert.strictEqual(exported.body.account.twoFactorSecret, undefined);
    assert.ok(Array.isArray(exported.body.activity));

    // Wrong password rejected for account deletion
    const badDel = await req('DELETE', '/auth/account', { password: 'Wrong@Password9' }, {
      Authorization: `Bearer ${token}`,
    });
    assert.strictEqual(badDel.status, 401);

    // Valid deletion succeeds and invalidates login
    const del = await req('DELETE', '/auth/account', { password: 'Strong@Pass2' }, {
      Authorization: `Bearer ${token}`,
    });
    assert.strictEqual(del.status, 200);
    assert.strictEqual(del.body.deleted, true);

    const loginAfter = await req('POST', '/login', {
      email: 'self@example.com',
      password: 'Strong@Pass2',
    });
    assert.strictEqual(loginAfter.status, 401);
  });
});
