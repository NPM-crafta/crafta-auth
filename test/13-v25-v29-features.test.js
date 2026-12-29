/**
 * 13 — Full live HTTP + MongoDB integration tests for v2.5–v2.9 features:
 *   - Passkeys (WebAuthn ES256 cryptographic ceremony)
 *   - Scoped API Keys (string & array scope enforcement)
 *   - OAuth 2.0 Device Authorization Grant (RFC 8628)
 *   - Refresh-Token Replay Detection (token-family revocation)
 *   - Multi-Tenant Organizations & Teams
 *   - OAuth 2.0 Authorization Code + PKCE (confidential + multiple public clients)
 */
const { describe, it, before, after } = require('./tiny-test');
const assert = require('assert');
const crypto = require('crypto');
const { webcrypto } = crypto;
const mongoose = require('mongoose');
const { buildApp, startApp, stopApp, req } = require('./helpers');

let server;
let app;

function b64u(buf) {
  return Buffer.from(buf).toString('base64url');
}

// Minimal CBOR encoder for WebAuthn attestationObject + EC2 COSE key in tests
function cborEncode(val) {
  if (typeof val === 'number') {
    if (val >= 0) {
      if (val < 24) return Buffer.from([val]);
      if (val < 256) return Buffer.from([0x18, val]);
      return Buffer.from([0x19, val >> 8, val & 0xff]);
    }
    const n = -1 - val;
    if (n < 24) return Buffer.from([0x20 | n]);
    return Buffer.from([0x38, n]);
  }
  if (Buffer.isBuffer(val) || val instanceof Uint8Array) {
    const b = Buffer.from(val);
    if (b.length < 24) return Buffer.concat([Buffer.from([0x40 | b.length]), b]);
    if (b.length < 256) return Buffer.concat([Buffer.from([0x58, b.length]), b]);
    const hdr = Buffer.alloc(3);
    hdr[0] = 0x59;
    hdr.writeUInt16BE(b.length, 1);
    return Buffer.concat([hdr, b]);
  }
  if (typeof val === 'string') {
    const b = Buffer.from(val, 'utf8');
    return Buffer.concat([Buffer.from([0x60 | b.length]), b]);
  }
  if (val instanceof Map) {
    const parts = [Buffer.from([0xa0 | val.size])];
    for (const [k, v] of val.entries()) {
      parts.push(cborEncode(k), cborEncode(v));
    }
    return Buffer.concat(parts);
  }
  throw new Error('Unsupported CBOR test type');
}

describe('13-v25-v29-features', () => {
  before(async () => {
    app = buildApp({
      baseUrl: 'http://127.0.0.1:3000',
      features: {
        emailVerification: false,
        loginAlerts: false,
        rateLimit: false,
        auditLogs: true,
        passkeys: true,
        apiKeys: true,
        deviceAuth: true,
        refreshSecurity: true,
        organizations: true,
        oauthAuthorization: true,
      },
      passkeys: {
        relyingPartyName: 'Crafta Test',
        relyingPartyId: '127.0.0.1',
      },
    });

    // Protected route using string scope 'read' (matches README usage)
    app.get('/api/read-only', app.apiKeyService.apiKeyAuth('read'), (request, res) => {
      res.json({ ok: true, userId: request.user.id, scopes: request.apiKey.scopes });
    });

    server = await startApp();
  });

  after(async () => {
    await stopApp();
  });

  it('passkeys (WebAuthn ES256): register, list, authenticate, remove', async () => {
    await req('POST', '/register', { name: 'PK User', email: 'pk@example.com', password: 'Strong@Pass1' });
    const login = await req('POST', '/login', { email: 'pk@example.com', password: 'Strong@Pass1' });
    const token = login.body.accessToken;

    const beginReg = await req('POST', '/auth/passkeys/register/begin', { name: 'Laptop' }, {
      Authorization: `Bearer ${token}`,
    });
    assert.strictEqual(beginReg.status, 200, `beginReg failed: ${JSON.stringify(beginReg.body)}`);
    const challenge = beginReg.body.options.challenge;

    // Generate real P-256 keypair with Node WebCrypto
    const kp = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const jwk = await webcrypto.subtle.exportKey('jwk', kp.publicKey);
    const xBuf = Buffer.from(jwk.x, 'base64url');
    const yBuf = Buffer.from(jwk.y, 'base64url');

    const coseMap = new Map([
      [1, 2],      // kty: EC2
      [3, -7],     // alg: ES256
      [-1, 1],     // crv: P-256
      [-2, xBuf],  // x
      [-3, yBuf],  // y
    ]);
    const credId = crypto.randomBytes(16);
    const rpIdHash = crypto.createHash('sha256').update('127.0.0.1').digest();
    const flags = Buffer.from([0x45]); // UP(0x01) + UV(0x04) + AT(0x40)
    const counter = Buffer.alloc(4);
    const aaguid = Buffer.alloc(16);
    const credLen = Buffer.alloc(2);
    credLen.writeUInt16BE(credId.length, 0);
    const authData = Buffer.concat([rpIdHash, flags, counter, aaguid, credLen, credId, cborEncode(coseMap)]);
    const attObj = cborEncode(new Map([[1, authData]]));
    const clientDataReg = Buffer.from(JSON.stringify({
      type: 'webauthn.create',
      challenge,
      origin: 'http://127.0.0.1:3000',
    }));

    const completeReg = await req('POST', '/auth/passkeys/register/complete', {
      name: 'Laptop',
      response: {
        clientDataJSON: b64u(clientDataReg),
        attestationObject: b64u(attObj),
      },
    }, { Authorization: `Bearer ${token}` });
    assert.strictEqual(completeReg.status, 200, `completeReg failed: ${JSON.stringify(completeReg.body)}`);
    assert.strictEqual(completeReg.body.registered, true);

    const list = await req('GET', '/auth/passkeys', undefined, { Authorization: `Bearer ${token}` });
    assert.strictEqual(list.status, 200);
    assert.strictEqual(list.body.passkeys.length, 1);

    // Begin authentication
    const beginAuth = await req('POST', '/auth/passkeys/login/begin', { email: 'pk@example.com' });
    assert.strictEqual(beginAuth.status, 200);
    const authChallenge = beginAuth.body.options.challenge;

    const authFlags = Buffer.from([0x05]); // UP + UV
    const authCounter = Buffer.from([0, 0, 0, 1]);
    const authenticatorData = Buffer.concat([rpIdHash, authFlags, authCounter]);
    const clientDataAuth = Buffer.from(JSON.stringify({
      type: 'webauthn.get',
      challenge: authChallenge,
      origin: 'http://127.0.0.1:3000',
    }));
    const clientDataHash = crypto.createHash('sha256').update(clientDataAuth).digest();
    const toSign = Buffer.concat([authenticatorData, clientDataHash]);
    const sig = await webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, kp.privateKey, toSign);

    const verifyAuth = await req('POST', '/auth/passkeys/login/verify', {
      email: 'pk@example.com',
      response: {
        clientDataJSON: b64u(clientDataAuth),
        authenticatorData: b64u(authenticatorData),
        signature: b64u(sig),
        credentialID: b64u(credId),
      },
    });
    assert.strictEqual(verifyAuth.status, 200, `verifyAuth failed: ${JSON.stringify(verifyAuth.body)}`);
    assert.ok(verifyAuth.body.accessToken);
    assert.strictEqual(verifyAuth.body.user.password, undefined);

    // Remove passkey
    const del = await req('DELETE', `/auth/passkeys/${b64u(credId)}`, undefined, {
      Authorization: `Bearer ${token}`,
    });
    assert.strictEqual(del.status, 200);
    assert.strictEqual(del.body.remaining.length, 0);
  });

  it('API keys enforce string scopes, list, and revoke', async () => {
    await req('POST', '/register', { name: 'AK User', email: 'ak@example.com', password: 'Strong@Pass1' });
    const login = await req('POST', '/login', { email: 'ak@example.com', password: 'Strong@Pass1' });
    const token = login.body.accessToken;

    const writeOnly = await req('POST', '/auth/api-keys', { name: 'WriteKey', scopes: ['write'] }, {
      Authorization: `Bearer ${token}`,
    });
    assert.strictEqual(writeOnly.status, 200, `create write key failed: ${JSON.stringify(writeOnly.body)}`);

    // Must be denied on 'read' route
    const denied = await req('GET', '/api/read-only', undefined, { 'X-Api-Key': writeOnly.body.rawKey });
    assert.strictEqual(denied.status, 403, `write-only key must not pass read scope, got ${denied.status}`);

    const readKey = await req('POST', '/auth/api-keys', { name: 'ReadKey', scopes: ['read'] }, {
      Authorization: `Bearer ${token}`,
    });
    assert.strictEqual(readKey.status, 200);

    const allowed = await req('GET', '/api/read-only', undefined, { 'X-Api-Key': readKey.body.rawKey });
    assert.strictEqual(allowed.status, 200);

    const listed = await req('GET', '/auth/api-keys', undefined, { Authorization: `Bearer ${token}` });
    assert.strictEqual(listed.status, 200);
    assert.strictEqual(listed.body.apiKeys.length, 2);

    const revoked = await req('DELETE', `/auth/api-keys/${readKey.body.apiKey.id}`, undefined, {
      Authorization: `Bearer ${token}`,
    });
    assert.strictEqual(revoked.status, 200);

    const afterRevoke = await req('GET', '/api/read-only', undefined, { 'X-Api-Key': readKey.body.rawKey });
    assert.strictEqual(afterRevoke.status, 401);
  });

  it('OAuth Device Authorization Grant (RFC 8628) full flow', async () => {
    const login = await req('POST', '/login', { email: 'ak@example.com', password: 'Strong@Pass1' });
    const token = login.body.accessToken;

    const grant = await req('POST', '/auth/device/authorize', { deviceId: 'cli-1' });
    assert.strictEqual(grant.status, 200);
    assert.ok(grant.body.device_code);
    assert.ok(grant.body.user_code);

    const pending = await req('POST', '/auth/device/token', { device_code: grant.body.device_code });
    assert.strictEqual(pending.status, 400);
    assert.strictEqual(pending.body.error, 'authorization_pending');

    const approve = await req('POST', '/auth/device/approve', {
      userCode: grant.body.user_code,
      deviceId: 'cli-1',
    }, { Authorization: `Bearer ${token}` });
    assert.strictEqual(approve.status, 200, `approve failed: ${JSON.stringify(approve.body)}`);

    const authorized = await req('POST', '/auth/device/token', { device_code: grant.body.device_code });
    assert.strictEqual(authorized.status, 200, `device token failed: ${JSON.stringify(authorized.body)}`);
    assert.ok(authorized.body.access_token);
    assert.ok(authorized.body.refresh_token);

    // Single-use
    const replay = await req('POST', '/auth/device/token', { device_code: grant.body.device_code });
    assert.strictEqual(replay.status, 400);
  });

  it('refreshSecurity detects rotated token replay and revokes all sessions', async () => {
    await req('POST', '/register', { name: 'Rep User', email: 'replay@example.com', password: 'Strong@Pass1' });
    const login = await req('POST', '/login', { email: 'replay@example.com', password: 'Strong@Pass1' });
    const firstAccess = login.body.accessToken;
    const firstRefresh = login.body.refreshToken;

    const rotated = await req('POST', '/refresh-token', { refreshToken: firstRefresh });
    assert.strictEqual(rotated.status, 200);
    const secondRefresh = rotated.body.refreshToken;

    // Replay the already-rotated token
    const replay = await req('POST', '/refresh-token', { refreshToken: firstRefresh });
    assert.strictEqual(replay.status, 401);
    assert.strictEqual(replay.body.code, 'AUTH_REFRESH_REUSED');

    // Second refresh token and live JWT must now be dead
    const afterFamilyKill = await req('POST', '/refresh-token', { refreshToken: secondRefresh });
    assert.strictEqual(afterFamilyKill.status, 401);

    const jwtDead = await req('PUT', '/profile', { name: 'Dead' }, { Authorization: `Bearer ${firstAccess}` });
    assert.strictEqual(jwtDead.status, 401);
  });

  it('organizations: create, invite, accept, permission check, switch, remove, dissolve', async () => {
    await req('POST', '/register', { name: 'Owner', email: 'owner@example.com', password: 'Strong@Pass1' });
    await req('POST', '/register', { name: 'Member', email: 'member@example.com', password: 'Strong@Pass1' });

    const ownerLogin = await req('POST', '/login', { email: 'owner@example.com', password: 'Strong@Pass1' });
    const memberLogin = await req('POST', '/login', { email: 'member@example.com', password: 'Strong@Pass1' });
    const ownerToken = ownerLogin.body.accessToken;
    const memberToken = memberLogin.body.accessToken;

    const created = await req('POST', '/auth/organizations', { name: 'Acme Corp' }, {
      Authorization: `Bearer ${ownerToken}`,
    });
    assert.strictEqual(created.status, 200, `org create failed: ${JSON.stringify(created.body)}`);
    const orgId = created.body.organization.id;

    // Non-member cannot read org details
    const nonMemberGet = await req('GET', `/auth/organizations/${orgId}`, undefined, {
      Authorization: `Bearer ${memberToken}`,
    });
    assert.strictEqual(nonMemberGet.status, 403);

    const invite = await req('POST', `/auth/organizations/${orgId}/invites`, {
      email: 'member@example.com',
      role: 'admin',
    }, { Authorization: `Bearer ${ownerToken}` });
    assert.strictEqual(invite.status, 200);

    const accept = await req('POST', '/auth/organizations/invites/accept', {
      token: invite.body.token,
    }, { Authorization: `Bearer ${memberToken}` });
    assert.strictEqual(accept.status, 200, `accept invite failed: ${JSON.stringify(accept.body)}`);
    assert.strictEqual(accept.body.membership.role, 'admin');

    const perm = await req('GET', `/auth/organizations/${orgId}/permissions/members:invite`, undefined, {
      Authorization: `Bearer ${memberToken}`,
    });
    assert.strictEqual(perm.status, 200);
    assert.strictEqual(perm.body.allowed, true);

    const sw = await req('POST', `/auth/organizations/${orgId}/switch`, {}, {
      Authorization: `Bearer ${memberToken}`,
    });
    assert.strictEqual(sw.status, 200);
    assert.strictEqual(sw.body.current, true);

    const removed = await req('DELETE', `/auth/organizations/${orgId}/members/${memberLogin.body.user.id}`, undefined, {
      Authorization: `Bearer ${ownerToken}`,
    });
    assert.strictEqual(removed.status, 200);

    const dissolved = await req('DELETE', `/auth/organizations/${orgId}`, undefined, {
      Authorization: `Bearer ${ownerToken}`,
    });
    assert.strictEqual(dissolved.status, 200);
    assert.strictEqual(dissolved.body.deleted, true);
  });

  it('OAuth 2.0 Authorization Code + PKCE: confidential & multiple public clients', async () => {
    await req('POST', '/register', { name: 'OAuth User', email: 'oauth@example.com', password: 'Strong@Pass1' });
    const login = await req('POST', '/login', { email: 'oauth@example.com', password: 'Strong@Pass1' });
    const token = login.body.accessToken;

    // Register two public PKCE-only clients (verifies sparse unique index on clientSecretHash)
    const pub1 = await req('POST', '/auth/oauth/clients', {
      clientName: 'SPA One',
      redirectUris: ['https://spa1.example.com/cb'],
      publicKey: true,
    }, { Authorization: `Bearer ${token}` });
    assert.strictEqual(pub1.status, 200, `pub1 failed: ${JSON.stringify(pub1.body)}`);
    assert.strictEqual(pub1.body.rawClientSecret, null);

    const pub2 = await req('POST', '/auth/oauth/clients', {
      clientName: 'SPA Two',
      redirectUris: ['https://spa2.example.com/cb'],
      publicKey: true,
    }, { Authorization: `Bearer ${token}` });
    assert.strictEqual(pub2.status, 200, `pub2 failed (sparse index check): ${JSON.stringify(pub2.body)}`);

    // Confidential client
    const conf = await req('POST', '/auth/oauth/clients', {
      clientName: 'Backend App',
      redirectUris: ['https://app.example.com/cb'],
      scopes: ['profile', 'email'],
    }, { Authorization: `Bearer ${token}` });
    assert.strictEqual(conf.status, 200);
    assert.ok(conf.body.rawClientSecret);

    const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
    const authz = await req('POST', '/auth/oauth/authorize', {
      clientId: conf.body.client.clientId,
      redirectUri: 'https://app.example.com/cb',
      state: 'xyz',
      codeVerifier: verifier,
      codeChallengeMethod: 'S256',
    }, { Authorization: `Bearer ${token}` });
    assert.strictEqual(authz.status, 200, `authorize failed: ${JSON.stringify(authz.body)}`);
    const code = authz.body.redirect.code;

    // Missing client_id must fail without burning the code
    const noClient = await req('POST', '/auth/oauth/token', {
      code,
      clientSecret: conf.body.rawClientSecret,
      codeVerifier: verifier,
    });
    assert.strictEqual(noClient.status, 400);
    assert.strictEqual(noClient.body.error, 'invalid_request');

    // Valid token exchange must succeed
    const exchange = await req('POST', '/auth/oauth/token', {
      code,
      clientId: conf.body.client.clientId,
      clientSecret: conf.body.rawClientSecret,
      redirectUri: 'https://app.example.com/cb',
      codeVerifier: verifier,
    });
    assert.strictEqual(exchange.status, 200, `token exchange failed: ${JSON.stringify(exchange.body)}`);
    assert.ok(exchange.body.access_token);
    assert.ok(exchange.body.refresh_token);

    // Code replay must fail
    const replay = await req('POST', '/auth/oauth/token', {
      code,
      clientId: conf.body.client.clientId,
      clientSecret: conf.body.rawClientSecret,
      codeVerifier: verifier,
    });
    assert.strictEqual(replay.status, 400);
    assert.strictEqual(replay.body.error, 'invalid_grant');

    // Revoke client
    const rev = await req('DELETE', `/auth/oauth/clients/${pub1.body.client.clientId}`, undefined, {
      Authorization: `Bearer ${token}`,
    });
    assert.strictEqual(rev.status, 200);
  });
});
