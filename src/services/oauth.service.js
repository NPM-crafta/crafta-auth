// src/services/oauth.service.js
/**
 * OauthService — OAuth 2.0 Authorization Code Grant + PKCE (v2.9.0).
 *
 * Backs the `oauthAuthorization` feature flag. Makes the app act as an
 * *external* OAuth provider (RFC 6749 §4.1 + RFC 7636): users register
 * third-party apps (clients), sign in to them, and the apps exchange a
 * single-use authorization code for the platform's own JWTs.
 *
 * Security model (mirrors the API-key service):
 *   - client secrets are generated as 32 random bytes; only the SHA-256
 *     hash is stored, the raw secret is shown exactly once at registration
 *   - public (PKCE-only) clients may omit the secret entirely — for SPAs
 *     and native apps where a secret can't be kept
 *   - redirectUris is an exact-match allowlist (no prefix/regex games) —
 *     open-redirect protection
 *   - codes are opaque, short-lived, and marked used atomically: exchange
 *     is single-use and race-safe (updateOne with usedAt: null guard)
 *
 * No new runtime dependencies — codes and secrets come from the built-in
 * crypto module.
 */
const crypto = require('crypto');
const OAuthClient = require('../models/oauth-client');
const OAuthCode = require('../models/oauth-code');
const ApiError = require('../utils/api-error');

const DEFAULTS = {
  codeTtlSec: 300, // 5 minutes — short-lived codes (RFC 6749 §4.1.2)
  maxPerUser: 5,   // active clients a user may register
  secretPrefixLen: 12
};

/** SHA-256 hex digest (client secrets). */
function hashClientSecret(secret) {
  return crypto.createHash('sha256').update(secret, 'utf8').digest('hex');
}

/**
 * RFC 7636 §4.2 — PKCE S256 challenge for a verifier:
 * BASE64URL(SHA256(ASCII(verifier)))
 * Exported so apps (and tests) can compute/verify challenges consistently.
 */
function computePkceChallenge(codeVerifier) {
  if (typeof codeVerifier !== 'string' || !codeVerifier) {
    throw ApiError.badRequest('codeVerifier is required');
  }
  const digest = crypto.createHash('sha256').update(codeVerifier, 'utf8').digest();
  return digest.toString('base64url');
}

function isValidVerifier(verifier) {
  // RFC 7636 §4.1: 43–128 characters, unreserved character set
  return typeof verifier === 'string' && /^[A-Za-z0-9\-._~]{43,128}$/.test(verifier);
}

function oAuthError(message, code, error) {
  // RFC 6749 §5.2-shaped error: 400 + machine-readable `error` field
  return new ApiError(message, code, 400, { error });
}

class OauthService {
  constructor(config = {}) {
    const oa = config.oauth || {};
    this.codeTtlSec = oa.codeTtlSec || DEFAULTS.codeTtlSec;
    this.maxClientsPerUser = oa.maxPerUser || DEFAULTS.maxPerUser;
    this.defaultRedirect = oa.defaultRedirect || `${config.baseUrl || 'http://localhost'}/auth/oauth/callback`;
  }

  /* ---------------------------------------------
        CLIENT REGISTRATION (confidential & public)
  --------------------------------------------- */

  /**
   * Register a new OAuth client owned by the user.
   * @returns {Promise<{client, rawClientSecret}>} raw secret shown exactly once
   */
  async registerClient(ownerUserId, {
    clientName = 'OAuth App',
    redirectUris = [],
    scopes = ['profile', 'email'],
    publicKey = false
  } = {}) {
    const active = await OAuthClient.countDocuments({
      ownerUserId,
      revokedAt: null
    });
    if (active >= this.maxClientsPerUser) {
      throw ApiError.conflict(`OAuth client limit reached (${this.maxClientsPerUser}). Revoke one first.`);
    }

    const uris = Array.isArray(redirectUris) && redirectUris.length
      ? redirectUris.map((u) => String(u).trim()).filter(Boolean)
      : [this.defaultRedirect];
    for (const uri of uris) {
      // Redirect targets must be real URLs on an allowed scheme — the
      // exact-match allowlist is enforced again at authorize time.
      // https-only, except localhost/127.0.0.1 over http (development),
      // so a short-lived code can never be intercepted in cleartext.
      let parsed;
      try {
        parsed = new URL(uri);
      } catch (_err) {
        throw ApiError.badRequest(`Invalid redirect URI '${uri}'`);
      }
      const localDev =
        parsed.protocol === 'http:' &&
        (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1');
      if (parsed.protocol !== 'https:' && !localDev) {
        throw ApiError.badRequest(
          `Invalid redirect URI '${uri}' (must be https, or http for localhost/127.0.0.1)`
        );
      }
    }

    const clientScopes = Array.isArray(scopes) && scopes.length ? scopes.map(String) : ['profile', 'email'];
    const clientId = `cl_${crypto.randomBytes(12).toString('base64url')}`;

    let rawSecret = null;
    let secretHash = undefined;
    let secretPrefix = '';
    if (!publicKey) {
      rawSecret = `cs_${crypto.randomBytes(32).toString('base64url')}`;
      secretHash = hashClientSecret(rawSecret);
      secretPrefix = rawSecret.slice(0, DEFAULTS.secretPrefixLen + 3);
    }

    const doc = await OAuthClient.create({
      clientId,
      clientName: String(clientName).slice(0, 120) || 'OAuth App',
      ownerUserId,
      clientSecretHash: secretHash,
      clientSecretPrefix: secretPrefix,
      redirectUris: uris,
      scopes: clientScopes
    });

    return { client: this._sanitizeClient(doc), rawClientSecret: rawSecret };
  }

  /** List the caller's clients (never includes the secret hash — only the prefix). */
  async listClients(ownerUserId) {
    const docs = await OAuthClient.find({ ownerUserId }).sort({ createdAt: -1 }).exec();
    return docs.map((d) => this._sanitizeClient(d));
  }

  /** Revoke a client by its public clientId. Returns the doc or null. */
  async revokeClient(ownerUserId, clientId, reason = 'user') {
    const doc = await OAuthClient.findOne({ clientId: String(clientId), ownerUserId }).exec();
    if (!doc || doc.revokedAt) return null;
    doc.revokedAt = new Date();
    doc.revokeReason = String(reason).slice(0, 80) || 'user';
    await doc.save();
    // Pending codes for a revoked client are no longer exchangable
    await OAuthCode.updateMany({ clientId: doc.clientId, usedAt: null }, { $set: { expiresAt: new Date(0) } });
    return this._sanitizeClient(doc);
  }

  /**
   * Authenticate a client at the token endpoint: by public id + (optional)
   * secret hash, or a public client presenting no secret.
   * @returns {Promise<{client, publicKey: boolean}>}
   */
  async identifyClient(clientId, rawSecret = null) {
    const doc = await OAuthClient.findOne({ clientId: String(clientId) }).select('+clientSecretHash').exec();
    if (!doc || doc.revokedAt) {
      throw oAuthError('Unknown or revoked OAuth client', 'AUTH_OAUTH_UNKNOWN_CLIENT', 'invalid_client');
    }
    if (doc.clientSecretHash) {
      // Confidential client: the secret must be presented and must match
      if (typeof rawSecret !== 'string' || hashClientSecret(rawSecret) !== doc.clientSecretHash) {
        throw oAuthError('Invalid client credentials', 'AUTH_OAUTH_BAD_CREDENTIALS', 'invalid_client');
      }
      return { client: this._sanitizeClient(doc), publicKey: false };
    }
    // Public (PKCE-only) client: a secret is never accepted
    return { client: this._sanitizeClient(doc), publicKey: true };
  }

  /* ---------------------------------------------
        AUTHORIZATION CODE ISSUE (user consent)
  --------------------------------------------- */

  /**
   * The logged-in user approves a client: mint a short-lived single-use code.
   * `codeVerifier` triggers PKCE (RFC 7636) — S256 by default, `plain`
   * accepted only for legacy clients.
   * @returns {Promise<{code, redirectUri, expiresIn}>} the app redirects the
   *   user back to redirectUri?code=...&state=...
   */
  async createAuthorizationCode(userId, {
    clientId,
    redirectUri,
    scopes = null,
    state = null,
    nonce = null,
    codeVerifier = null,
    codeChallengeMethod = 'S256',
    clientIp = null
  } = {}) {
    if (!clientId || typeof clientId !== 'string') {
      throw oAuthError('client_id is required', 'AUTH_OAUTH_MISSING_CLIENT_ID', 'invalid_request');
    }
    const clientDoc = await OAuthClient.findOne({ clientId }).exec();
    if (!clientDoc || clientDoc.revokedAt) {
      throw oAuthError('Unknown or revoked OAuth client', 'AUTH_OAUTH_UNKNOWN_CLIENT', 'invalid_client');
    }
    const client = this._sanitizeClient(clientDoc);

    // Open-redirect protection: exact match against the registered allowlist
    const uri = String(redirectUri || '');
    if (!client.redirectUris.includes(uri)) {
      throw oAuthError('redirect_uri is not registered for this client', 'AUTH_OAUTH_BAD_REDIRECT', 'invalid_request');
    }

    // Requested scopes must be a subset of what the client was granted
    const requested = Array.isArray(scopes) && scopes.length ? scopes.map(String) : client.scopes;
    const granted = new Set(client.scopes || []);
    for (const s of requested) {
      if (!granted.has(s)) {
        throw oAuthError(`Scope '${s}' is not granted to this client`, 'AUTH_OAUTH_BAD_SCOPE', 'invalid_scope');
      }
    }

    // PKCE: store the challenge at authorize time, verify at exchange
    let challenge;
    let method = null;
    if (codeVerifier) {
      if (!isValidVerifier(codeVerifier)) {
        throw oAuthError('Invalid PKCE code_verifier (43–128 unreserved chars)', 'AUTH_OAUTH_BAD_PKCE', 'invalid_request');
      }
      method = codeChallengeMethod === 'plain' ? 'plain' : 'S256';
      challenge = method === 'S256' ? computePkceChallenge(codeVerifier) : codeVerifier;
    }

    const code = `oc_${crypto.randomBytes(24).toString('base64url')}`;
    await OAuthCode.create({
      code,
      clientId: client.clientId,
      userId,
      redirectUri: uri,
      scopes: requested,
      state: state ? String(state).slice(0, 256) : undefined,
      nonce: nonce ? String(nonce).slice(0, 256) : undefined,
      codeChallenge: challenge,
      codeChallengeMethod: method,
      expiresAt: new Date(Date.now() + this.codeTtlSec * 1000),
      clientIp: clientIp ? String(clientIp).slice(0, 64) : undefined
    });

    return {
      code,
      redirectUri: uri,
      state: state || undefined,
      nonce: nonce || undefined,
      expiresIn: this.codeTtlSec
    };
  }

  /* ---------------------------------------------
        TOKEN EXCHANGE (single-use, race-safe)
  --------------------------------------------- */

  /**
   * Atomically claim a code. Returns the record, or throws an RFC-shaped
   * error. The claim sets usedAt so two racing requests can never both win.
   */
  async _claimCode(code, clientId = null) {
    const filter = clientId
      ? { code: String(code), clientId: String(clientId), usedAt: null }
      : { code: String(code), usedAt: null };
    const doc = await OAuthCode.findOneAndUpdate(
      filter,
      { $set: { usedAt: new Date() } },
      { new: true }
    );
    if (!doc) {
      throw oAuthError('Unknown or already-used authorization code', 'AUTH_OAUTH_CODE_INVALID', 'invalid_grant');
    }
    return doc;
  }

  /**
   * Exchange an authorization code for tokens.
   * @param {object} opts { code, redirectUri, codeVerifier, clientId, clientSecret }
   * @returns {Promise<{record, client, publicKey}>}
   */
  async exchangeCode({ code, redirectUri = null, codeVerifier = null, clientId, clientSecret = null } = {}) {
    if (!code || typeof code !== 'string') {
      throw oAuthError('code is required', 'AUTH_OAUTH_CODE_INVALID', 'invalid_grant');
    }
    // client_id is mandatory (RFC 6749 §4.1.3): the code can only be claimed
    // by the client it was issued to, identified (and authenticated) first.
    if (!clientId || typeof clientId !== 'string') {
      throw oAuthError('client_id is required', 'AUTH_OAUTH_MISSING_CLIENT_ID', 'invalid_request');
    }

    const identified = await this.identifyClient(clientId, clientSecret);
    const client = identified.client;
    const publicKey = identified.publicKey;

    const record = await this._claimCode(code, client.clientId);

    // The code is bound to its client — prevent cross-client replay
    if (record.clientId !== client.clientId) {
      throw oAuthError('Code was issued to a different client', 'AUTH_OAUTH_CODE_INVALID', 'invalid_grant');
    }
    // Public (PKCE-only) clients must have registered a challenge
    if (publicKey && !record.codeChallenge) {
      throw oAuthError('PKCE code_verifier is required for public clients', 'AUTH_OAUTH_PKCE_REQUIRED', 'invalid_request');
    }
    if (record.expiresAt && Date.now() > record.expiresAt) {
      throw oAuthError('Authorization code has expired', 'AUTH_OAUTH_CODE_EXPIRED', 'expired_token');
    }
    if (redirectUri && record.redirectUri && record.redirectUri !== String(redirectUri)) {
      throw oAuthError('redirect_uri does not match the authorization request', 'AUTH_OAUTH_BAD_REDIRECT', 'invalid_request');
    }
    // PKCE verification (RFC 7636 §4.2)
    if (record.codeChallenge) {
      if (!codeVerifier) {
        throw oAuthError('code_verifier is required (PKCE)', 'AUTH_OAUTH_PKCE_REQUIRED', 'invalid_request');
      }
      let ok;
      if (record.codeChallengeMethod === 'plain') {
        ok = codeVerifier === record.codeChallenge;
      } else {
        ok = computePkceChallenge(codeVerifier) === record.codeChallenge;
      }
      if (!ok) {
        throw oAuthError('PKCE code_verifier does not match the registered challenge', 'AUTH_OAUTH_PKCE_FAILED', 'invalid_request');
      }
    }

    return { record, client, publicKey };
  }

  /** Prune expired / used code records (cron or on demand). */
  async pruneExpired() {
    const res = await OAuthCode.deleteMany({
      $or: [
        { expiresAt: { $lte: new Date() } },
        { usedAt: { $ne: null } }
      ]
    });
    return res.deletedCount;
  }

  _sanitizeClient(doc) {
    return {
      clientId: doc.clientId,
      clientName: doc.clientName,
      ownerUserId: doc.ownerUserId,
      isPublic: !doc.clientSecretHash,
      secretPrefix: doc.clientSecretPrefix || null,
      redirectUris: doc.redirectUris,
      scopes: doc.scopes,
      createdAt: doc.createdAt,
      revokedAt: doc.revokedAt || null
    };
  }
}

module.exports = OauthService;
module.exports.DEFAULTS = DEFAULTS;
module.exports.hashClientSecret = hashClientSecret;
module.exports.computePkceChallenge = computePkceChallenge;
module.exports.isValidVerifier = isValidVerifier;
module.exports.oAuthError = oAuthError;
