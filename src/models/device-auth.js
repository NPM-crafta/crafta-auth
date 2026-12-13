// src/models/device-auth.js
const mongoose = require('mongoose');

/**
 * DeviceAuth — OAuth 2.0 Device Authorization Grant records (RFC 8628).
 *
 * A headless client (CLI, TV, kiosk) requests a deviceCode + userCode.
 * The user enters userCode in a browser and approves it with a normal
 * logged-in session. The device then polls with the deviceCode until the
 * grant is approved, at which point tokens are issued exactly once.
 */
const deviceAuthSchema = new mongoose.Schema({
  // Short human-friendly code, "XXXX-XXXX" — shown to the user
  userCode: { type: String, required: true, unique: true, index: true },
  // Long opaque code the device polls with — never shown to the user
  deviceCode: { type: String, required: true, unique: true, index: true, select: false },
  // Set when a logged-in user approves the code
  userId: { type: mongoose.Schema.Types.ObjectId, index: true, select: false },
  approved: { type: Boolean, default: false },
  approvedAt: { type: Date },
  approvedBy: { type: mongoose.Schema.Types.ObjectId },
  // Opaque identifier the device reports, if any (e.g. "my-laptop")
  deviceId: { type: String },
  // Tokens have been issued for this code (single-use enforcement)
  verified: { type: Boolean, default: false },
  verifiedAt: { type: Date },
  expiresAt: { type: Date, required: true },
  clientIp: { type: String }
}, { timestamps: true });

deviceAuthSchema.index({ expiresAt: 1 });

module.exports = mongoose.model('DeviceAuth', deviceAuthSchema);
