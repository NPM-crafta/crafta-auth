// src/models/api-key.js
const mongoose = require('mongoose');

/**
 * ApiKey — per-user API keys (NEW in v2.6.0).
 *
 * Only the SHA-256 hash of the key is ever stored. The raw key is returned
 * exactly once at creation. Keys are scoped, optionally expiring, and can
 * be revoked individually or in bulk (revokeAllForUser on ban/delete).
 */
const apiKeySchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, required: true, index: true },
  name: { type: String, default: 'API Key' },
  // e.g. ['read'], ['read','write'], ['admin']
  scopes: { type: [String], default: ['read'] },
  // SHA-256 hex digest of the raw key — used for O(1) lookup
  keyHash: { type: String, required: true, unique: true, select: false },
  // Short human-readable prefix so users can identify keys in lists
  keyPrefix: { type: String, default: '' },
  lastUsedAt: { type: Date },
  lastUsedIp: { type: String },
  expiresAt: { type: Date },
  revokedAt: { type: Date },
  revokeReason: { type: String }
}, { timestamps: true });

apiKeySchema.index({ userId: 1, revokedAt: 1 });
apiKeySchema.index({ keyHash: 1 }, { sparse: true });

module.exports = mongoose.model('ApiKey', apiKeySchema);
