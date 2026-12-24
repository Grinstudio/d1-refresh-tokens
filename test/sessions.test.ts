import { beforeEach, describe, expect, it } from "vitest";
import { uuid5 } from "../src/crypto";
import { Sessions, type Tokens } from "../src/sessions";
import { SqliteD1 } from "./d1_sqlite";

// The DNS namespace of RFC 4122, used here only as a well-known test value.
const NAMESPACE = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";
const T0 = Date.UTC(2026, 0, 15);
const DAY = 24 * 60 * 60 * 1000;
const TABLES = ["accounts", "token_families", "refresh_tokens", "access_tokens", "audit_log"];
const failed = { code: "authentication_failed" };
const required = { code: "authentication_required" };

let db: SqliteD1;
let now: number;
let sessions: Sessions;
let first: Tokens;
const auth = (tokens: Tokens) => sessions.authenticate(`Bearer ${tokens.access_token}`);

beforeEach(async () => {
  db = new SqliteD1();
  now = T0;
  sessions = new Sessions(db, NAMESPACE, () => now);
  first = await sessions.login("subject-a");
});

describe("sign-in", () => {
  it("derives account IDs by RFC 4122 version 5", async () => {
    expect(await uuid5(NAMESPACE, "python.org")).toBe("886313e1-3b8a-5372-9b90-0c9aee199e5d");
    expect(first.account_id).toBe(await uuid5(NAMESPACE, "subject-a"));
    expect((await sessions.login("subject-a")).account_id).toBe(first.account_id);
  });

  it("stores neither the subject nor any token, only hashes", () => {
    expect(first.expires_in).toBe(900);
    expect(first.access_token).toMatch(/^sa_[A-Za-z0-9_-]{43}$/);
    expect(first.refresh_token).toMatch(/^sr_[A-Za-z0-9_-]{43}$/);
    const stored = JSON.stringify(TABLES.map((table) => db.rows(`SELECT * FROM ${table}`)));
    for (const value of ["subject-a", first.access_token, first.refresh_token]) expect(stored).not.toContain(value);
  });

  it("refuses an empty subject", async () => {
    await expect(sessions.login("")).rejects.toMatchObject(failed);
  });
});

describe("access tokens", () => {
  it("needs a live access token in a Bearer header", async () => {
    expect(await auth(first)).toBe(first.account_id);
    await expect(sessions.authenticate(null)).rejects.toMatchObject(required);
    await expect(sessions.authenticate(`Basic ${first.access_token}`)).rejects.toMatchObject(required);
    await expect(sessions.authenticate(`Bearer ${first.refresh_token}`)).rejects.toMatchObject(failed);
    now = T0 + 900_000;
    await expect(auth(first)).rejects.toMatchObject(failed);
  });
});

describe("rotation and sign-out", () => {
  it("rotates the refresh token and keeps the same account", async () => {
    const next = await sessions.refresh(first.refresh_token);
    expect(next.account_id).toBe(first.account_id);
    expect(next.refresh_token).not.toBe(first.refresh_token);
    expect(await auth(next)).toBe(first.account_id);
  });

  it("hands out the new tokens even when the cleanup after the rotation fails", async () => {
    db.failNext = /^DELETE FROM access_tokens/;
    const next = await sessions.refresh(first.refresh_token);
    expect(db.failNext).toBeUndefined();
    expect(await auth(next)).toBe(first.account_id);
  });

  it("treats reuse of a rotated refresh token as theft and signs that device out", async () => {
    const otherDevice = await sessions.login("subject-a");
    const next = await sessions.refresh(first.refresh_token);
    await expect(sessions.refresh(first.refresh_token)).rejects.toMatchObject(failed);
    await expect(auth(next)).rejects.toMatchObject(failed);
    await expect(sessions.refresh(next.refresh_token)).rejects.toMatchObject(failed);
    expect(await auth(otherDevice)).toBe(first.account_id);
    expect(db.rows("SELECT action FROM audit_log").map((row) => row.action)).toContain("refresh_refused");
  });

  it("lets only one of two simultaneous refreshes win, and closes the session", async () => {
    const results = await Promise.allSettled([sessions.refresh(first.refresh_token), sessions.refresh(first.refresh_token)]);
    expect(results.map((result) => result.status).sort()).toEqual(["fulfilled", "rejected"]);
    expect(db.rows("SELECT revoked_at FROM token_families")[0].revoked_at).not.toBeNull();
  });

  it("rejects an expired refresh token", async () => {
    now = T0 + 30 * DAY;
    await expect(sessions.refresh(first.refresh_token)).rejects.toMatchObject(failed);
  });

  it.each(["", "sr_short", `sa_${"A".repeat(43)}`, `sr_${"A".repeat(43)}`])("rejects refresh token '%s'", async (token) => {
    await expect(sessions.refresh(token)).rejects.toMatchObject(failed);
    expect(db.rows("SELECT * FROM refresh_tokens")).toHaveLength(1);
    expect(await auth(first)).toBe(first.account_id);
  });

  it("signs out the whole session: access and refresh stop working, nothing new is issued", async () => {
    await sessions.logout(first.refresh_token);
    await expect(auth(first)).rejects.toMatchObject(failed);
    await expect(sessions.refresh(first.refresh_token)).rejects.toMatchObject(failed);
    expect(db.rows("SELECT * FROM access_tokens")).toHaveLength(1);
    expect(db.rows("SELECT * FROM refresh_tokens")).toHaveLength(1);
  });

  it("signs out idempotently and does not reveal unknown tokens", async () => {
    await sessions.logout(first.refresh_token);
    await sessions.logout(first.refresh_token);
    await sessions.logout(`sr_${"B".repeat(43)}`);
    await expect(sessions.logout("not-a-token")).rejects.toMatchObject(failed);
  });

  it("cleans up expired tokens of the same account on the next sign-in", async () => {
    now = T0 + 31 * DAY;
    await sessions.login("subject-a");
    expect(db.rows("SELECT * FROM access_tokens WHERE expires_at <= ?", now)).toEqual([]);
    expect(db.rows("SELECT * FROM refresh_tokens WHERE expires_at <= ?", now)).toEqual([]);
  });
});

describe("account isolation", () => {
  it("signing out or deleting A leaves B alone", async () => {
    const b = await sessions.login("subject-b");
    expect(b.account_id).not.toBe(first.account_id);
    await sessions.logout(first.refresh_token);
    expect(await auth(b)).toBe(b.account_id);
    await sessions.deleteAccount(first.account_id);
    for (const table of TABLES) {
      expect(db.rows(`SELECT * FROM ${table} WHERE account_id = ?`, first.account_id)).toEqual([]);
      expect(db.rows(`SELECT * FROM ${table} WHERE account_id = ?`, b.account_id).length).toBeGreaterThan(0);
    }
    expect(await auth(b)).toBe(b.account_id);
    await expect(sessions.refresh(first.refresh_token)).rejects.toMatchObject(failed);
  });
});
