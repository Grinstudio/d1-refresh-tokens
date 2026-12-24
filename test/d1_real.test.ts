import { readFileSync } from "node:fs";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { D1Database } from "../src/d1";
import { Sessions } from "../src/sessions";

/**
 * The same flows against the real local D1 engine (workerd via Miniflare, fully
 * offline): migration syntax, ON CONFLICT, INSERT…SELECT, batch atomicity,
 * `meta.changes` and foreign keys as D1 implements them.
 */
const NAMESPACE = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";
const failed = { code: "authentication_failed" };
let mf: Miniflare;
let db: D1Database;
let sessions: Sessions;

beforeAll(async () => {
  mf = new Miniflare(convertV4MiniflareOptions({
    modules: true,
    script: "export default { fetch() { return new Response(null, { status: 404 }); } }",
    compatibilityDate: "2026-10-01",
    d1Databases: ["DB"],
  }));
  db = await mf.getD1Database("DB") as unknown as D1Database;
  const migration = readFileSync(new URL("../migrations/0001_sessions.sql", import.meta.url), "utf8")
    .split("\n").filter((line) => !line.trim().startsWith("--")).join("\n");
  for (const statement of migration.split(";").map((part) => part.trim()).filter(Boolean)) {
    await db.prepare(statement).run();
  }
  sessions = new Sessions(db, NAMESPACE);
}, 60_000);

afterAll(async () => { await mf?.dispose(); });

describe("sessions on the real D1 engine", () => {
  it("signs in, rotates, detects reuse and signs out", async () => {
    const first = await sessions.login("real-a");
    expect(await sessions.authenticate(`Bearer ${first.access_token}`)).toBe(first.account_id);
    const second = await sessions.refresh(first.refresh_token);
    expect(second.account_id).toBe(first.account_id);
    await expect(sessions.refresh(first.refresh_token)).rejects.toMatchObject(failed);
    await expect(sessions.authenticate(`Bearer ${second.access_token}`)).rejects.toMatchObject(failed);

    const third = await sessions.login("real-a");
    await sessions.logout(third.refresh_token);
    await expect(sessions.authenticate(`Bearer ${third.access_token}`)).rejects.toMatchObject(failed);
    await expect(sessions.refresh(third.refresh_token)).rejects.toMatchObject(failed);
  });

  it("lets only one of eight simultaneous refreshes win", async () => {
    const start = await sessions.login("real-race");
    const results = await Promise.allSettled(Array.from({ length: 8 }, () => sessions.refresh(start.refresh_token)));
    expect(results.filter((result) => result.status === "fulfilled")).toHaveLength(1);
    const rows = await db.prepare("SELECT COUNT(*) AS n FROM refresh_tokens WHERE account_id = ?")
      .bind(start.account_id).first<{ n: number }>();
    expect(rows?.n).toBe(2);
  });

  it("erases one account and keeps the other", async () => {
    const a = await sessions.login("real-c");
    const b = await sessions.login("real-d");
    await sessions.deleteAccount(a.account_id);
    for (const table of ["accounts", "token_families", "refresh_tokens", "access_tokens", "audit_log"]) {
      const left = await db.prepare(`SELECT COUNT(*) AS n FROM ${table} WHERE account_id = ?`).bind(a.account_id).first<{ n: number }>();
      expect(left?.n).toBe(0);
    }
    expect(await sessions.authenticate(`Bearer ${b.access_token}`)).toBe(b.account_id);
  });

  it("enforces foreign keys and rolls back a failed batch", async () => {
    await expect(db.batch([
      db.prepare("INSERT INTO accounts (account_id, created_at) VALUES ('batch-probe', 1)"),
      db.prepare("INSERT INTO access_tokens (token_hash, family_id, account_id, expires_at) VALUES ('h', 'missing', 'batch-probe', 1)"),
    ])).rejects.toThrow();
    expect(await db.prepare("SELECT * FROM accounts WHERE account_id = 'batch-probe'").first()).toBeNull();
  });
});
