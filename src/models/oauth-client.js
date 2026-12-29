// src/models/oauth-client.js
const mongoose = require('mongoose');

/**
 * OAuthClient — registered OAuth 2.0 applications (NEW in v2.9.0).
 *
 * Makes the app act as an *external* OAuth 2.0 provider (Authorization Code
 * + PKCE): third-party apps register a client, their users sign in to them,
 * and they exchange an authorization code for tokens.
 *
 * Mirrors the API-key pattern: only the SHA-256 hash of the client secret is
 * ever stored. The raw secret is returned exactly once at registration.
 */
const oauthClientSchema = new mongoose.Schema({
  // Opaque public identifier — safe to share ("cl_…")
  clientId: { type: String, required: true, unique: true, index: true },
  clientName: { type: String, required: true, default: 'OAuth App', trim: true },
  // The authenticated user who registered this client
  ownerUserId: { type: mongoose.Schema.Types.ObjectId, required: true, index: true },
  // SHA-256 hex digest of the raw secret — O(1) confidential-client auth.
  // Absent for public (PKCE-only) clients, e.g. SPAs and native apps.
  clientSecretHash: { type: String, unique: true, sparse: true, select: false },
  // Short human-readable prefix so owners can tell clients apart
  clientSecretPrefix: { type: String, default: '' },
  // Exact allowed redirect targets (open-redirect protection)
  redirectUris: { type: [String], required: true, default: [] },
  // Granted scope set, e.g. ['profile','email']
  scopes: { type: [String], default: ['profile', 'email'] },
  revokedAt: { type: Date },
  revokeReason: { type: String }
}, { timestamps: true });

oauthClientSchema.index({ ownerUserId: 1, revokedAt: 1 });

module.exports = mongoose.model('OAuthClient', oauthClientSchema);
