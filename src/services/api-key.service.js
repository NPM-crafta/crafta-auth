// src/services/api-key.service.js
/**
 * ApiKeyService — per-user, scoped API keys (NEW in v2.6.0).
 *
 * Backs the `apiKeys` feature flag. Raw keys are returned exactly once at
 * creation; only the SHA-256 hash is stored, so keys can be looked up in O(1)
 * and are safe to keep in Mongo. Keys can be named, scoped, optionally
 * expiring, and revoked individually or in bulk (e.g. on account ban/delete).
 *
 * No new runtime dependencies — the key material is generated with
 * crypto.randomBytes and hashed with the built-in crypto module.
 */
const crypto = require('crypto');
const ApiKey = require('../models/api-key');
const ApiError = require('../utils/api-error');

/** Character set used for the human-facing key prefix (unambiguous). */
const PREFIX_LEN = 12;
/** Number of random bytes for the key body — 32 bytes → 64 hex chars. */
const KEY_BYTES = 32;
/** Default cap of active keys per user. */
const DEFAULT_MAX_KEYS = 10;
const VALID_SCOPES = new Set(['read', 'write', 'admin']);

function sha256Hex(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

class ApiKeyService {
  constructor(config = {}) {
    const ak = config.apiKeys || {};
    this.maxPerUser = ak.maxPerUser || DEFAULT_MAX_KEYS;
    this.defaultTtlDays = ak.defaultTtlDays || null; // null = no default expiry
  }

  /**
   * Create a new API key for the user.
   * @returns {Promise<{apiKey: object, rawKey: string}>}
   */
  async create(userId, { name = 'API Key', scopes = ['read'], expiresAt = null } = {}) {
    const userScopes = (Array.isArray(scopes) && scopes.length ? scopes : ['read'])
      .map((s) => String(s));
    for (const s of userScopes) {
      if (!VALID_SCOPES.has(s)) {
        throw ApiError.badRequest(`Invalid scope '${s}'. Allowed: ${[...VALID_SCOPES].join(', ')}`);
      }
    }

    const active = await ApiKey.countDocuments({
      userId,
      revokedAt: null // matches both explicit null and missing
    });
    if (active >= this.maxPerUser) {
      throw ApiError.conflict(`API key limit reached (${this.maxPerUser}). Revoke one first.`);
    }

    // sk_ prefix + 32 random hex bytes = the only time the raw key exists
    const rawKey = `sk_${crypto.randomBytes(KEY_BYTES).toString('hex')}`;
    const prefix = rawKey.slice(0, PREFIX_LEN + 3); // include "sk_"

    const doc = await ApiKey.create({
      userId,
      name: String(name).slice(0, 120) || 'API Key',
      scopes: userScopes,
      keyHash: sha256Hex(rawKey),
      keyPrefix: prefix,
      expiresAt: expiresAt ? new Date(expiresAt) : (this.defaultTtlDays
        ? new Date(Date.now() + this.defaultTtlDays * 86400000)
        : undefined)
    });

    return { apiKey: this._sanitize(doc), rawKey };
  }

  /**
   * List the user's keys (never includes the hash — only the prefix).
   */
  async list(userId) {
    const docs = await ApiKey.find({ userId }).sort({ createdAt: -1 }).exec();
    return docs.map((d) => this._sanitize(d));
  }

  /**
   * Look up and validate a raw key presented via the X-Api-Key header.
   * @returns {Promise<{apiKey, user} | null>} null when the key is unknown/revoked/expired.
   */
  async authenticate(rawKey, ip) {
    if (typeof rawKey !== 'string' || rawKey.length < 16) return null;
    const doc = await ApiKey.findOne({ keyHash: sha256Hex(rawKey) }).exec();
    if (!doc) return null;

    if (doc.revokedAt) return null;
    if (doc.expiresAt && Date.now() > doc.expiresAt) return null;

    // touch last-used (fire and forget-ish, but awaited for correctness)
    doc.lastUsedAt = new Date();
    if (ip) doc.lastUsedIp = String(ip).slice(0, 64);
    await doc.save();

    return { apiKey: this._sanitize(doc), user: doc.userId };
  }

  /**
   * Revoke a key by id. Returns the sanitized doc, or null if not found.
   */
  async revoke(userId, id, reason = 'user') {
    const doc = await ApiKey.findOne({ _id: id, userId }).exec();
    if (!doc) return null;
    doc.revokedAt = new Date();
    doc.revokeReason = String(reason).slice(0, 80) || 'user';
    await doc.save();
    return this._sanitize(doc);
  }

  /**
   * Revoke every active key for a user (call on ban / delete).
   */
  async revokeAllForUser(userId) {
    const res = await ApiKey.updateMany(
      { userId, revokedAt: null },
      { $set: { revokedAt: new Date(), revokeReason: 'account' } }
    );
    return res.modifiedCount;
  }

  /**
   * Build a middleware factory: `apiKeyAuth(scopes?)` verifies the
   * X-Api-Key header, loads the user, and attaches req.user + req.apiKey.
   */
  apiKeyAuth(scopes = null) {
    const User = require('../models/user');
    return async (req, res, next) => {
      try {
        const rawKey = req.get('x-api-key') || (req.headers['x-api-key']);
        if (!rawKey) throw ApiError.unauthorized('Missing X-Api-Key header');

        const auth = await this.authenticate(rawKey, req.ip);
        if (!auth) throw ApiError.unauthorized('Invalid or expired API key');

        const user = await User.findById(auth.user);
        if (!user || user.isBanned) {
          throw ApiError.unauthorized('API key owner is not available');
        }

        const requiredScopes = typeof scopes === 'string'
          ? [scopes]
          : (Array.isArray(scopes) ? scopes : []);

        if (requiredScopes.length) {
          const have = new Set(auth.apiKey.scopes || []);
          if (!requiredScopes.every((s) => have.has(s))) {
            throw ApiError.forbidden(`API key lacks required scope: ${requiredScopes.join(', ')}`);
          }
        }

        req.user = { id: user._id, _id: user._id, email: user.email, role: user.role };
        req.apiKey = auth.apiKey;
        next();
      } catch (err) {
        next(err);
      }
    };
  }

  _sanitize(doc) {
    return {
      id: String(doc._id),
      name: doc.name,
      scopes: doc.scopes,
      prefix: doc.keyPrefix,
      createdAt: doc.createdAt,
      lastUsedAt: doc.lastUsedAt || null,
      lastUsedIp: doc.lastUsedIp || null,
      expiresAt: doc.expiresAt || null,
      revokedAt: doc.revokedAt || null,
      active: !doc.revokedAt && (!doc.expiresAt || Date.now() < doc.expiresAt)
    };
  }
}

module.exports = ApiKeyService;
