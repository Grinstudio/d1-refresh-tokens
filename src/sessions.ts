import type { D1Database, D1PreparedStatement } from "./d1";
import { randomToken, randomUuid, sha256Hex, uuid5 } from "./crypto";

/**
 * Accounts and sessions in Cloudflare D1: short-lived access tokens, rotating
 * refresh tokens, and detection of a refresh token that is used twice.
 *
 * Isolation rule: an account ID is taken only from a verified subject or from a
 * stored token hash, never from request input, and every statement that touches
 * account data is bound to that ID.
 *
 * D1 has no interactive transactions or row locks. Every race-sensitive step is
 * therefore one conditional statement or one `batch()` (an atomic transaction).
 */

export const ACCESS_TOKEN_SECONDS = 900;
export const REFRESH_TOKEN_DAYS = 30;
const ACCESS_PREFIX = "sa_";
const REFRESH_PREFIX = "sr_";
const TOKEN = /^s[ar]_[A-Za-z0-9_-]{43}$/;

export interface Tokens {
  access_token: string;
  refresh_token: string;
  expires_in: number;
  account_id: string;
}

/** The caller answers 401. The message never says which check failed. */
export class AuthError extends Error {
  constructor(readonly code: "authentication_required" | "authentication_failed") {
    super(code);
  }
}

export class Sessions {
  /**
   * @param accountNamespace a UUID of your own. Account IDs are derived from it,
   * so it must never change once accounts exist.
   */
  constructor(
    private readonly db: D1Database,
    private readonly accountNamespace: string,
    private readonly now: () => number = Date.now,
  ) {}

  /**
   * Starts a session. `subject` must come from an identity token that the caller
   * has already verified (signature, issuer, audience, expiry). The account ID is
   * derived from it; the subject itself is not stored.
   */
  async login(subject: string): Promise<Tokens> {
    if (!subject) throw new AuthError("authentication_failed");
    const accountId = await uuid5(this.accountNamespace, subject);
    const now = this.now();
    const familyId = randomUuid();
    const pair = await newPair(now);
    await this.db.batch([
      this.db.prepare("INSERT INTO accounts (account_id, created_at) VALUES (?, ?) ON CONFLICT DO NOTHING")
        .bind(accountId, now),
      this.db.prepare("INSERT INTO token_families (family_id, account_id, created_at) VALUES (?, ?, ?)")
        .bind(familyId, accountId, now),
      this.db.prepare("INSERT INTO refresh_tokens (token_hash, family_id, account_id, expires_at) VALUES (?, ?, ?, ?)")
        .bind(pair.refreshHash, familyId, accountId, pair.refreshExpires),
      this.db.prepare("INSERT INTO access_tokens (token_hash, family_id, account_id, expires_at) VALUES (?, ?, ?, ?)")
        .bind(pair.accessHash, familyId, accountId, pair.accessExpires),
      this.db.prepare("INSERT INTO audit_log (event_id, account_id, action, created_at) VALUES (?, ?, 'login', ?)")
        .bind(randomUuid(), accountId, now),
      ...this.cleanup(accountId, now),
    ]);
    return pair.tokens(accountId);
  }

  /**
   * Rotates a refresh token. The used token is marked in the same transaction
   * that inserts its successor, and only while its family is not revoked, so a
   * concurrent logout or a second refresh cannot both win. Presenting a used,
   * expired or revoked token revokes the whole family (theft signal).
   */
  async refresh(refreshToken: string): Promise<Tokens> {
    requireShape(refreshToken, REFRESH_PREFIX);
    const now = this.now();
    const oldHash = await sha256Hex(refreshToken);
    const pair = await newPair(now);
    const results = await this.db.batch<{ account_id: string }>([
      this.db.prepare(
        `UPDATE refresh_tokens SET used_at = ?, successor_hash = ?
         WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?
           AND family_id IN (SELECT family_id FROM token_families WHERE revoked_at IS NULL)`,
      ).bind(now, pair.refreshHash, oldHash, now),
      // Both inserts find a row only if the update above was the one that won.
      this.db.prepare(
        `INSERT INTO refresh_tokens (token_hash, family_id, account_id, expires_at)
         SELECT ?, family_id, account_id, ? FROM refresh_tokens
         WHERE token_hash = ? AND successor_hash = ?`,
      ).bind(pair.refreshHash, pair.refreshExpires, oldHash, pair.refreshHash),
      this.db.prepare(
        `INSERT INTO access_tokens (token_hash, family_id, account_id, expires_at)
         SELECT ?, family_id, account_id, ? FROM refresh_tokens
         WHERE token_hash = ? AND successor_hash = ?`,
      ).bind(pair.accessHash, pair.accessExpires, oldHash, pair.refreshHash),
      this.db.prepare("SELECT account_id FROM refresh_tokens WHERE token_hash = ?").bind(pair.refreshHash),
    ]);
    const accountId = results[3].results[0]?.account_id;
    if (results[0].meta.changes !== 1 || !accountId) {
      await this.revokeFamilyOf(oldHash, now, "refresh_refused");
      throw new AuthError("authentication_failed");
    }
    // The rotation is committed. If this housekeeping failed the call, the client would never get its new
    // tokens, and its retry with the old one would look like theft. The next sign-in or refresh cleans up.
    await this.db.batch(this.cleanup(accountId, now)).catch(() => undefined);
    return pair.tokens(accountId);
  }

  /** Idempotent: an unknown but well-formed token is simply already signed out. */
  async logout(refreshToken: string): Promise<void> {
    requireShape(refreshToken, REFRESH_PREFIX);
    await this.revokeFamilyOf(await sha256Hex(refreshToken), this.now(), "logout");
  }

  /** `Authorization` header → account ID, only while its session family is live. */
  async authenticate(authorization: string | null): Promise<string> {
    const token = bearer(authorization);
    requireShape(token, ACCESS_PREFIX);
    const row = await this.db.prepare(
      `SELECT a.account_id AS account_id FROM access_tokens a
       JOIN token_families f ON f.family_id = a.family_id
       WHERE a.token_hash = ? AND a.expires_at > ? AND f.revoked_at IS NULL`,
    ).bind(await sha256Hex(token), this.now()).first<{ account_id: string }>();
    if (!row) throw new AuthError("authentication_failed");
    return row.account_id;
  }

  /** Erasure: every row of this account, in one transaction. */
  async deleteAccount(accountId: string): Promise<void> {
    await this.db.batch(["access_tokens", "refresh_tokens", "token_families", "audit_log", "accounts"]
      .map((table) => this.db.prepare(`DELETE FROM ${table} WHERE account_id = ?`).bind(accountId)));
  }

  private async revokeFamilyOf(tokenHash: string, now: number, action: string): Promise<void> {
    await this.db.batch([
      this.db.prepare(
        `UPDATE token_families SET revoked_at = ?
         WHERE family_id = (SELECT family_id FROM refresh_tokens WHERE token_hash = ?) AND revoked_at IS NULL`,
      ).bind(now, tokenHash),
      this.db.prepare(
        `INSERT INTO audit_log (event_id, account_id, action, created_at)
         SELECT ?, account_id, ?, ? FROM refresh_tokens WHERE token_hash = ?`,
      ).bind(randomUuid(), action, now, tokenHash),
    ]);
  }

  /** Expired tokens of this account only; families with no live token remain as history. */
  private cleanup(accountId: string, now: number): D1PreparedStatement[] {
    return [
      this.db.prepare("DELETE FROM access_tokens WHERE account_id = ? AND expires_at <= ?").bind(accountId, now),
      this.db.prepare("DELETE FROM refresh_tokens WHERE account_id = ? AND expires_at <= ?").bind(accountId, now),
    ];
  }
}

/** An access token never passes as a refresh token, and nothing malformed reaches the database. */
function requireShape(token: string, prefix: string): void {
  if (!token.startsWith(prefix) || !TOKEN.test(token)) throw new AuthError("authentication_failed");
}

function bearer(authorization: string | null): string {
  const value = authorization?.trim();
  const match = value && value.length <= 8192 ? /^Bearer (\S+)$/i.exec(value) : null;
  if (!match) throw new AuthError("authentication_required");
  return match[1];
}

async function newPair(now: number) {
  const access = randomToken(ACCESS_PREFIX);
  const refresh = randomToken(REFRESH_PREFIX);
  return {
    accessHash: await sha256Hex(access),
    refreshHash: await sha256Hex(refresh),
    accessExpires: now + ACCESS_TOKEN_SECONDS * 1000,
    refreshExpires: now + REFRESH_TOKEN_DAYS * 24 * 60 * 60 * 1000,
    tokens: (accountId: string): Tokens => ({
      access_token: access,
      refresh_token: refresh,
      expires_in: ACCESS_TOKEN_SECONDS,
      account_id: accountId,
    }),
  };
}
