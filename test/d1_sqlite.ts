import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import type { D1Database, D1PreparedStatement, D1Result } from "../src/d1";

/**
 * In-memory stand-in for a D1 binding, for fast unit tests. It mirrors the D1
 * rules this module relies on: foreign keys on, no interactive transactions
 * from the caller, and `batch()` as an all-or-nothing transaction. The real D1
 * engine is exercised separately in `d1_real.test.ts`.
 */
export class SqliteD1 implements D1Database {
  readonly sqlite = new DatabaseSync(":memory:");
  /** When set, the next matching statement throws (a simulated D1 failure). */
  failNext: RegExp | undefined;

  constructor() {
    this.sqlite.exec("PRAGMA foreign_keys = ON");
    this.sqlite.exec(readFileSync(new URL("../migrations/0001_sessions.sql", import.meta.url), "utf8"));
  }

  prepare(query: string): D1PreparedStatement {
    if (/^\s*(BEGIN|COMMIT|ROLLBACK|SAVEPOINT|RELEASE)\b/i.test(query)) {
      throw new Error("D1 does not allow interactive transactions");
    }
    return new Statement(this, query, []);
  }

  async batch<T = Record<string, unknown>>(statements: D1PreparedStatement[]): Promise<D1Result<T>[]> {
    this.sqlite.exec("BEGIN");
    try {
      const results = statements.map((statement) => (statement as Statement).execute<T>());
      this.sqlite.exec("COMMIT");
      return results;
    } catch (error) {
      this.sqlite.exec("ROLLBACK");
      throw error;
    }
  }

  rows(query: string, ...params: (string | number | null)[]) {
    return this.sqlite.prepare(query).all(...params) as Record<string, unknown>[];
  }
}

class Statement implements D1PreparedStatement {
  constructor(
    private readonly db: SqliteD1,
    private readonly query: string,
    private readonly params: unknown[],
  ) {}

  bind(...values: unknown[]): D1PreparedStatement {
    for (const value of values) {
      if (value === undefined) throw new Error("D1_TYPE_ERROR: undefined cannot be bound");
    }
    return new Statement(this.db, this.query, values);
  }

  execute<T>(): D1Result<T> {
    if (this.db.failNext?.test(this.query)) {
      this.db.failNext = undefined;
      throw new Error("simulated D1 failure");
    }
    const statement = this.db.sqlite.prepare(this.query);
    const params = this.params as (string | number | null)[];
    if (statement.columns().length > 0) {
      return { results: statement.all(...params) as T[], success: true, meta: { changes: 0 } };
    }
    const info = statement.run(...params);
    return { results: [], success: true, meta: { changes: Number(info.changes) } };
  }

  async first<T>(): Promise<T | null> {
    return (this.execute<T>().results[0] ?? null);
  }

  async all<T>(): Promise<D1Result<T>> {
    return this.execute<T>();
  }

  async run<T>(): Promise<D1Result<T>> {
    return this.execute<T>();
  }
}
