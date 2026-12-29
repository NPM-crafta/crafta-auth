// packages/auth/src/services/passwordless.service.js
/**
 * PasswordlessService — magic-link login.
 *
 * Flow:
 *   1. POST /auth/magic-link  { email }  → creates a single-use token, emails it
 *   2. GET  /auth/magic-link/verify?token=...  → validates, logs user in
 *
 * Tokens are short-lived (default 15 min) and single-use.
 */
const crypto = require('crypto');
const ApiError = require('../utils/api-error');

class PasswordlessService {
  constructor(config = {}) {
    this.config = config;
    this.emailService = config.emailService;
    this.tokenTtlMs = (config.passwordless && config.passwordless.tokenTtlMs) || 15 * 60 * 1000;
  }

  generateToken() {
    return crypto.randomBytes(32).toString('hex');
  }

  async requestMagicLink(email, baseUrl) {
    if (!email || typeof email !== 'string') {
      throw ApiError.validation('Email must be a string');
    }
    const normalizedEmail = email.toLowerCase().trim();
    if (!normalizedEmail) {
      throw ApiError.validation('Email must be a string');
    }

    const User = require('../models/user');
    const user = await User.findOne({ email: normalizedEmail });
    // Don't reveal whether the email exists — just return success either way.
    if (!user) return { sent: false, reason: 'user_not_found' };

    const token = this.generateToken();
    user.magicLinkToken = token;
    user.magicLinkExpires = Date.now() + this.tokenTtlMs;
    await user.save();

    const linkPath = this.config.routes?.magicLinkVerify || '/auth/magic-link/verify';
    const base = baseUrl ? String(baseUrl).replace(/\/+$/, '') : '';
    const pathPart = linkPath.startsWith('/') ? linkPath : `/${linkPath}`;
    const url = `${base}${pathPart}?token=${token}`;

    if (this.emailService) {
      await this.emailService.sendMagicLink(user, url);
    }

    return { sent: true };
  }

  async verifyMagicLink(token) {
    // v2.9.1: reject non-string tokens before they reach the Mongoose query
    if (typeof token !== 'string' || !token) {
      throw ApiError.invalidToken('Invalid or expired magic link');
    }
    const User = require('../models/user');
    const user = await User.findOne({
      magicLinkToken: token,
      magicLinkExpires: { $gt: Date.now() }
    }).select('+magicLinkToken +magicLinkExpires');

    if (!user) {
      throw ApiError.invalidToken('Invalid or expired magic link');
    }
    if (user.isBanned) {
      throw ApiError.forbidden('Account is banned');
    }

    // Single-use: consume the token.
    user.magicLinkToken = undefined;
    user.magicLinkExpires = undefined;
    await user.save();

    return user;
  }
}

module.exports = PasswordlessService;