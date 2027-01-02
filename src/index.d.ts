export interface CraftaAuthRoutes {
  register?: string;
  login?: string;
  verify?: string;
  forgotPassword?: string;
  resetPassword?: string;
  refreshToken?: string;
  profile?: string;
  changePassword?: string;
  twoFactor?: string;
  roles?: string;
  permissions?: string;
  magicLink?: string;
}

export interface PasswordPolicyConfig {
  minLength?: number;
  requireUppercase?: boolean;
  requireLowercase?: boolean;
  requireNumbers?: boolean;
  requireSpecialChars?: boolean;
  expiryDays?: number;
  minStrength?: number;
  passwordHistory?: number;
}

export interface SmtpConfig {
  host: string;
  port: number;
  auth: {
    user: string;
    pass: string;
  };
  from: string;
}

export interface SocialGoogleConfig {
  clientID: string;
  clientSecret: string;
  callbackURL: string;
}

export interface SocialFacebookConfig {
  clientID: string;
  clientSecret: string;
  callbackURL: string;
  profileFields?: string[];
}

export interface SocialGitHubConfig {
  clientID: string;
  clientSecret: string;
  callbackURL: string;
  scope?: string[];
}

export interface SocialConfig {
  google?: SocialGoogleConfig | null;
  facebook?: SocialFacebookConfig | null;
  github?: SocialGitHubConfig | null;
}

export interface EnvConfig {
  JWT_SECRET: string;
  [key: string]: any;
}

export interface RateLimitConfig {
  loginMax?: number;
  twoFAMax?: number;
  forgotPasswordMax?: number;
  refreshMax?: number;
  registerMax?: number;
  /** Per-route max overrides keyed by route name (e.g. "login", "register", "2fa") */
  [routeName: string]: number | undefined;
}

export interface WebhookConfig {
  url: string;
  events?: string[];
  secret?: string;
}

export interface SessionConfig {
  maxSessions?: number;
  sessionExpiryMs?: number;
  /** Milliseconds before expiry at which the X-Session-Expires-In warning header is emitted. Default: 300000 (5 min). */
  warningThresholdMs?: number;
  /** Enable IP binding for additional session security */
  ipBinding?: boolean;
  /** Regenerate session ID on login (invalidates old sessions) */
  regenerateSessionIdOnLogin?: boolean;
}

export interface LockoutConfig {
  maxAttempts?: number;
  lockDurationMs?: number;
}

export interface AuthFeaturesConfig {
  emailVerification?: boolean;
  loginAlerts?: boolean;
  securityAttempts?: boolean;
  rateLimit?: boolean;
  auditLogs?: boolean;
  twoFactor?: boolean;
  csrf?: boolean;
  passwordless?: boolean;
  webhooks?: boolean;
  socialAccountLinking?: boolean;
  sessionManagement?: boolean;
  passwordStrengthMeter?: boolean;
  emailOtp?: boolean;
  adminPanel?: boolean;
  passkeys?: boolean;
  apiKeys?: boolean;
  deviceAuth?: boolean;
  /**
   * v2.7.0 — refresh-token replay detection with token-family revocation.
   * When a rotated (already-used) refresh token is presented again, every
   * refresh token and all live JWTs for the user are revoked and the
   * request fails with AUTH_REFRESH_REUSED. Default: false.
   */
  refreshSecurity?: boolean;
  /**
   * v2.8.0 — multi-tenant organizations & teams. Users create organizations,
   * invite teammates by email (opaque token returned once), and check
   * owner/admin/member roles plus fine-grained permissions.
   * Default: false.
   */
  organizations?: boolean;
  /**
   * v2.9.0 — OAuth 2.0 authorization code grant + PKCE (RFC 6749 §4.1,
   * RFC 7636). The app acts as an external OAuth provider: users register
   * third-party clients, sign in to them, and the clients exchange a
   * single-use code for the platform's JWTs. Default: false.
   */
  oauthAuthorization?: boolean;
  /**
   * v2.9.3 — self-service security activity log (/auth/activity), GDPR account
   * data export (/auth/export), and password-confirmed self-deletion (DELETE /auth/account).
   * Default: false.
   */
  selfService?: boolean;
}

export interface OtpConfig {
  ttlMs?: number;
  digits?: number;
  maxAttempts?: number;
}

export interface PasskeyCredential {
  id: string;
  name?: string;
  cose?: {
    kty: number;
    crv?: number;
    x?: string;
    y?: string;
    n?: string;
    e?: string;
  };
  signCount?: number;
  createdAt?: Date;
}

export interface PasskeyConfig {
  relyingPartyName?: string;
  relyingPartyId?: string;
  ttlMs?: number;
  requireUserVerification?: boolean;
}

export interface ApiKeyConfig {
  /** Max active (non-revoked) keys per user. Default: 10 */
  maxPerUser?: number;
  /** Default key lifetime in days when expiresAt is not given. Default: null (no expiry) */
  defaultTtlDays?: number | null;
}

export interface ApiKeyInfo {
  id: string;
  name: string;
  scopes: string[];
  prefix: string;
  createdAt: Date;
  lastUsedAt: Date | null;
  lastUsedIp: string | null;
  expiresAt: Date | null;
  revokedAt: Date | null;
  active: boolean;
}

export interface CreateApiKeyResult {
  apiKey: ApiKeyInfo;
  /** Raw key — returned only once, at creation. Store it; it is not retrievable. */
  rawKey: string;
}

export interface DeviceAuthConfig {
  /** Seconds until a device grant expires. Default: 600 (RFC 8628 floor) */
  expiresIn?: number;
  /** Suggested polling interval in seconds. Default: 5 */
  interval?: number;
  /** Consecutive no-progress polls before a slow_down is signalled. Default: 3 */
  slowDownAfter?: number;
}

export interface DeviceAuthorizationResponse {
  device_code: string;
  user_code: string;
  verification_uri: string;
  verification_uri_complete: string;
  interval: number;
  expires_in: number;
}

export type DevicePollStatus = 'pending' | 'slow_down' | 'authorized';

export interface DevicePollResult {
  status: DevicePollStatus;
  interval?: number;
}

export interface DeviceTokenResult {
  access_token: string;
  refresh_token: string;
  token_type: 'Bearer';
  user: {
    id: string;
    email: string;
    role: string;
  };
}

export type OrgRole = 'owner' | 'admin' | 'member';

export interface OrganizationConfig {
  /** Max organizations one user may own. Default: 5 */
  maxPerUser?: number;
  /** Invite lifetime in days. Default: 7 */
  inviteTtlDays?: number;
}

export interface OrganizationInfo {
  id: string;
  name: string;
  slug: string;
  ownerId: string;
  memberCount: number;
  createdAt: Date;
  updatedAt: Date;
  /** The caller's role in this org (null when unknown) */
  role: OrgRole | null;
}

export interface OrgMember {
  userId: string;
  role: OrgRole;
  permissions: string[];
  joinedAt: Date | null;
}

export interface OrgInvite {
  email: string;
  role: 'admin' | 'member';
  status: 'pending' | 'accepted' | 'revoked';
  invitedBy: string | null;
  expiresAt: Date | null;
}

export interface CreateOrganizationResult {
  organization: OrganizationInfo;
}

export interface InviteMemberResult {
  invite: OrgInvite;
  /** Opaque invite token — returned exactly once; assemble the email/link from inviteUrl */
  token: string;
  inviteUrl: string;
}

export interface AcceptInviteResult {
  organization: OrganizationInfo;
  membership: OrgMember;
}

export interface DeleteOrganizationResult {
  deleted: boolean;
  organization: OrganizationInfo;
}

export interface OauthConfig {
  /** Seconds until an issued authorization code expires. Default: 300 */
  codeTtlSec?: number;
  /** Max active (non-revoked) OAuth clients per user. Default: 5 */
  maxPerUser?: number;
  /** Fallback redirect_uri when a client registers none. Default: `${baseUrl}/auth/oauth/callback` */
  defaultRedirect?: string;
}

export interface OauthClientInfo {
  clientId: string;
  clientName: string;
  ownerUserId: string;
  /** True when the client is PKCE-only (no client secret) */
  isPublic: boolean;
  /** Stable prefix of the (hash-only stored) secret — for identification */
  secretPrefix: string | null;
  redirectUris: string[];
  scopes: string[];
  createdAt: Date;
  revokedAt: Date | null;
}

export interface CreateOauthClientResult {
  client: OauthClientInfo;
  /** Raw client secret — returned exactly once. Public (PKCE-only) clients: null */
  rawClientSecret: string | null;
}

export interface OauthAuthorizationResult {
  code: string;
  redirectUri: string;
  state?: string;
  nonce?: string;
  expiresIn: number;
}

export interface OauthTokenResult {
  access_token: string;
  refresh_token: string;
  token_type: 'Bearer';
  expiresIn: string;
  user: {
    id: string;
    email: string;
    role: string;
  };
  scopes: string[];
}

export interface CraftaAuthRoutes {
  register?: string;
  login?: string;
  verify?: string;
  forgotPassword?: string;
  resetPassword?: string;
  refreshToken?: string;
  profile?: string;
  changePassword?: string;
  twoFactor?: string;
  roles?: string;
  permissions?: string;
  magicLink?: string;
  magicLinkVerify?: string;
  accountsLink?: string;
  listSessions?: string;
}

export interface LinkedAccount {
  provider: 'google' | 'github' | 'facebook';
  providerId: string;
  email: string;
  linkedAt: Date;
}

export interface SessionInfo {
  sessionId: string;
  userAgent: string;
  ip: string;
  createdAt: Date;
  lastActiveAt: Date;
  expiresAt?: Date;
}

export interface AuthConfig {
  strategy?: 'jwt';
  fields?: string[];
  routes?: CraftaAuthRoutes;
  mongoUrl?: string;
  maxLoginAttempts?: number;
  emailVerification?: boolean;
  loginAlerts?: boolean;
  passwordPolicy?: PasswordPolicyConfig;
  smtp?: SmtpConfig | null;
  social?: SocialConfig;
  env?: EnvConfig;
  accessTokenExpiry?: string;
  refreshTokenDays?: number;
  enableCSRF?: boolean;
  limits?: RateLimitConfig;
  baseUrl?: string;
  emailTemplateDir?: string;
  features?: AuthFeaturesConfig;
  logging?: boolean;
  webhooks?: WebhookConfig;
  session?: SessionConfig;
  lockout?: LockoutConfig;
  otp?: OtpConfig;
  passkeys?: PasskeyConfig;
  apiKeys?: ApiKeyConfig;
  deviceAuth?: DeviceAuthConfig;
  organizations?: OrganizationConfig;
  oauth?: OauthConfig;
}

export interface AdminUser {
  _id: string;
  email: string;
  role: string;
  isVerified: boolean;
  isBanned: boolean;
  bannedAt?: Date;
  bannedReason?: string;
  createdAt: Date;
  updatedAt: Date;
}

export interface AdminListResult {
  users: AdminUser[];
  total: number;
  page: number;
  pages: number;
}

export class ApiError extends Error {
  code: string;
  status: number;
  details?: any;
  constructor(message: string, code?: string, status?: number, details?: any);
  static unauthorized(message?: string, details?: any): ApiError;
  static forbidden(message?: string, details?: any): ApiError;
  static notFound(message?: string, details?: any): ApiError;
  static validation(message?: string, details?: any): ApiError;
  static badRequest(message?: string, details?: any): ApiError;
  static conflict(message?: string, details?: any): ApiError;
  static tooManyRequests(message?: string, details?: any): ApiError;
  static accountLocked(message?: string, details?: any): ApiError;
  static invalidCredentials(message?: string, details?: any): ApiError;
  static invalidToken(message?: string, details?: any): ApiError;
  static expiredToken(message?: string, details?: any): ApiError;
  static refreshTokenReused(message?: string, details?: any): ApiError;
  static emailNotVerified(message?: string, details?: any): ApiError;
  static twoFactorRequired(message?: string, details?: any): ApiError;
  static twoFactorFailed(message?: string, details?: any): ApiError;
  static passwordPolicy(message?: string, details?: any): ApiError;
  static passwordReuse(message?: string, details?: any): ApiError;
  static smtpDisabled(message?: string, details?: any): ApiError;
  static socialAuthFailed(message?: string, details?: any): ApiError;
  static internal(message?: string, details?: any): ApiError;
  static isApiError(err: unknown): err is ApiError;
  static normalize(err: unknown): ApiError;
}

export interface AuthEvent {
  type: string;
  userId?: string;
  timestamp: string;
  metadata?: Record<string, any>;
}

export interface AuthService {
  register(userData: any): Promise<any>;
  verifyEmail(token: string): Promise<any>;
  login(email: string, password: string, deviceInfo: any): Promise<any>;
  verify2FA(userId: string, code: string): Promise<any>;
  refreshToken(refreshToken: string): Promise<any>;
  forgotPassword(email: string): Promise<any>;
  resetPassword(token: string, newPassword: string): Promise<any>;
  generateBackupCodes(userId: string, mfaService: any): Promise<string[]>;
  updateProfile(userId: string, updates: any): Promise<any>;
  generateTokens(user: any): Promise<{ accessToken: string; refreshToken: string }>;
  logout(userId: string, sessionId: string): Promise<boolean>;
  handleSocialLogin(provider: string, profile: any): Promise<any>;
  linkSocialAccount(userId: string, provider: string, providerId: string): Promise<any>;
  unlinkSocialAccount(userId: string, provider: string): Promise<any>;
  requestEmailOtp(email: string, deviceInfo: any): Promise<any>;
  verifyEmailOtp(email: string, code: string, deviceInfo: any): Promise<any>;
  listUsers(filters?: any): Promise<AdminListResult>;
  banUser(userId: string, reason?: string): Promise<any>;
  unbanUser(userId: string): Promise<any>;
  setUserRole(userId: string, role: string): Promise<any>;
  deleteUser(userId: string): Promise<any>;
  beginPasskeyRegistration(userId: string, displayName?: string): Promise<any>;
  completePasskeyRegistration(userId: string, response: any, displayName?: string): Promise<any>;
  beginPasskeyLogin(email: string, deviceInfo?: any): Promise<any>;
  verifyPasskeyLogin(email: string, response: any, deviceInfo?: any): Promise<any>;
  removePasskey(userId: string, credentialId: string): Promise<any>;
  createApiKey(userId: string, opts?: { name?: string; scopes?: string[]; expiresAt?: Date | string }): Promise<CreateApiKeyResult>;
  listApiKeys(userId: string): Promise<ApiKeyInfo[]>;
  revokeApiKey(userId: string, keyId: string, reason?: string): Promise<ApiKeyInfo | null>;
  deviceAuthorize(opts?: { deviceId?: string; clientIp?: string }): Promise<DeviceAuthorizationResponse>;
  deviceApprove(userId: string, userCode: string, deviceId?: string): Promise<any>;
  deviceToken(deviceCode: string, deviceInfo?: any): Promise<DevicePollResult | DeviceTokenResult>;
  createOrganization(userId: string, opts?: { name?: string; slug?: string }): Promise<CreateOrganizationResult>;
  listOrganizations(userId: string): Promise<OrganizationInfo[]>;
  getOrganizationMembership(orgId: string, userId: string): Promise<{ organization: OrganizationInfo | null; membership: OrgMember | null }>;
  inviteOrganizationMember(orgId: string, actorId: string, opts?: { email?: string; role?: 'admin' | 'member' }): Promise<InviteMemberResult>;
  acceptOrganizationInvite(token: string, userId: string): Promise<AcceptInviteResult>;
  removeOrganizationMember(orgId: string, actorId: string, memberId: string): Promise<{ removed: boolean; member: OrgMember }>;
  checkOrganizationPermission(orgId: string, userId: string, permission: string): Promise<boolean>;
  deleteOrganization(orgId: string, actorId: string): Promise<DeleteOrganizationResult>;
  /** v2.9.0 — register a new OAuth client owned by the user (raw secret returned once) */
  oauthRegisterClient(userId: string, opts?: { clientName?: string; redirectUris?: string[]; scopes?: string[]; publicKey?: boolean }): Promise<CreateOauthClientResult>;
  /** v2.9.0 — list the user's registered OAuth clients */
  oauthListClients(userId: string): Promise<OauthClientInfo[]>;
  /** v2.9.0 — revoke one of the user's clients (and its pending codes) */
  oauthRevokeClient(userId: string, clientId: string, reason?: string): Promise<OauthClientInfo | null>;
  /** v2.9.0 — issue a single-use authorization code for a client (PKCE supported) */
  oauthAuthorize(userId: string, opts?: { clientId?: string; redirectUri?: string; scopes?: string[]; state?: string; nonce?: string; codeVerifier?: string; codeChallengeMethod?: 'S256' | 'plain' }): Promise<OauthAuthorizationResult>;
  /** v2.9.0 — exchange an authorization code for the platform's JWTs */
  oauthToken(opts: { code?: string; clientId?: string; clientSecret?: string; redirectUri?: string; codeVerifier?: string }): Promise<OauthTokenResult>;
  /** v2.9.0 — prune expired / used OAuth code records; returns the count deleted */
  oauthPrune(): Promise<number>;
  /** v2.9.3 — change password for an authenticated user and rotate tokens */
  changePassword(userId: string, currentPassword: string, newPassword: string): Promise<{ accessToken: string; refreshToken: string; user: any }>;
  /** v2.9.3 — begin 2FA TOTP setup (returns secret and QR data URL) */
  setup2FA(userId: string, mfaService?: MFAService, issuer?: string): Promise<{ secret: string; qrCode: string }>;
  /** v2.9.3 — confirm 2FA enrollment and receive single-use backup codes */
  enable2FA(userId: string, code: string, mfaService?: MFAService): Promise<{ twoFactorEnabled: boolean; backupCodes: string[] }>;
  /** v2.9.3 — disable 2FA with password and live TOTP or backup code */
  disable2FA(userId: string, password: string, code: string, mfaService?: MFAService): Promise<{ twoFactorEnabled: boolean }>;
  /** v2.9.3 — regenerate single-use backup codes with password confirmation */
  regenerateBackupCodes(userId: string, password: string, mfaService?: MFAService): Promise<string[]>;
  /** v2.9.3 — export sanitized user account and activity data (GDPR portability) */
  exportAccountData(userId: string, auditService?: AuditService): Promise<any>;
  /** v2.9.3 — delete own account after password confirmation */
  deleteOwnAccount(userId: string, password: string): Promise<{ deleted: boolean }>;
}

export interface RoleService {
  createRole(roleData: any): Promise<any>;
  getRoleByName(name: string): Promise<any>;
  updateRole(name: string, updates: any): Promise<any>;
  deleteRole(name: string): Promise<void>;
  assignPermissions(roleName: string, permissions: any[]): Promise<any>;
  checkPermission(role: string, resource: string, action: string): Promise<boolean>;
}

export interface AuditService {
  logActivity(data: any): Promise<any>;
  getUserActivity(userId: string, filters?: any): Promise<any[]>;
  getActivityByDateRange(startDate: Date, endDate: Date): Promise<any[]>;
  getFailedLoginAttempts(userId: string, timeWindow: number): Promise<number>;
}

export interface MFAService {
  generateSecret(label: string, issuer?: string): Promise<{ secret: string; qrCode: string }>;
  verifyToken(token: string, secret: string): boolean;
  generateBackupCodes(): Array<{ raw: string; hash: string }>;
  verifyBackupCode(rawCode: string, storedCodes?: any[]): any;
}

export interface PasswordPolicyService {
  validate(password: string, userInfo?: any): { isValid: boolean; errors: string[]; strength: number; strengthScore: number };
  allowsReuse(password: string, passwordHistory: any[], bcrypt: any): Promise<boolean>;
  isExpired(lastChange: Date): boolean;
}

/** Returns a heuristic password strength score from 0 (very weak) to 4 (very strong). */
export function getPasswordStrength(password: string): number;

export function auth(config?: AuthConfig): (app: any) => void;
export function normalizeError(err: unknown): ApiError;

export interface AdaptiveTestCase {
  name: string;
  feature: string;
  run: (cfg: AuthConfig, log: any) => Promise<void>;
}

export function inferFeatureFlags(authConfig?: AuthConfig): Record<string, boolean>;
export function runAdaptiveTests(
  authConfig?: AuthConfig,
  featureFlags?: Record<string, boolean>,
  opts?: { logging?: boolean }
): Promise<boolean>;
export const testCatalog: AdaptiveTestCase[];
