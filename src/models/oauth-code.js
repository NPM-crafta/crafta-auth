// src/models/oauth-code.js
const mongoose = require('mongoose');

/**
 * OAuthCode — single-use authorization codes (RFC 6749 §4.1, RFC 7636 PKCE).
 *
 * Issued at /auth/oauth/authorize to a logged-in user, exchanged exactly
 * once at /auth/oauth/token for access + refresh tokens. Codes are short-
 * lived (default 5 min) and marked used atomically on exchange.
 */
const oauthCodeSchema = new mongoose.Schema({
  // High-entropy opaque code — never shown to the user (select: false)
  code: { type: String, required: true, unique: true, index: true, select: false },
  clientId: { type: String, required: true, index: true },
  userId: { type: mongoose.Schema.Types.ObjectId, required: true },
  // Must exactly match the value registered in the client's redirectUris
  redirectUri: { type: String, required: true },
  scopes: { type: [String], default: [] },
  // Client-supplied, echoed back on the redirect (never verified server-side)
  state: { type: String },
  // OIDC-style nonce — echoed back on token exchange
  nonce: { type: String },
  // PKCE (RFC 7636): challenge registered at authorize, verifier at exchange
  codeChallenge: { type: String },
  codeChallengeMethod: { type: String, enum: ['S256', 'plain'], default: 'S256' },
  expiresAt: { type: Date, required: true },
  // Set (with usedAt) on successful exchange — enforces single-use
  usedAt: { type: Date, default: null },
  clientIp: { type: String }
}, { timestamps: true });

oauthCodeSchema.index({ expiresAt: 1 });

module.exports = mongoose.model('OAuthCode', oauthCodeSchema);
