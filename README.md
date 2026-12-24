# d1-refresh-tokens

Sessions for a Cloudflare Worker with D1: 15-minute access tokens, 30-day refresh tokens that change
on every use, and detection of a stolen one. TypeScript, no runtime dependencies.

## In plain words

When you sign in to an app, it keeps a long-lived key so that you do not type your password every day.
If someone copies that key, they can use your account for weeks. Here every key works once and is
replaced at each use. If an old key shows up again, somebody may have a copy, so the session is
closed and the copy is worthless.

Useful for any web or mobile product with accounts that runs on Cloudflare Workers and does not want a
separate session service.

## The problem

A refresh token lives long, so a stolen one is worth a lot. The usual answer is rotation: every refresh
token works once, and using it a second time means that two parties hold it. This is easy to get wrong
under concurrency. D1 has no interactive transactions, so "check that it is unused, then mark it" lets
two requests through.

## How it works

```mermaid
sequenceDiagram
    participant App
    participant Thief
    participant Sessions
    App->>Sessions: login
    Sessions-->>App: refresh token 1
    App->>Sessions: refresh with token 1
    Sessions-->>App: refresh token 2
    Thief->>Sessions: refresh with token 1 again
    Sessions-->>Thief: refused, the whole session is closed
    App->>Sessions: refresh with token 2
    Sessions-->>App: refused, sign in again
```

- **One winner.** `refresh` marks the old token with the hash of its successor in one conditional update.
  The inserts in the same `batch()` find their row only if that update won.
- **Families.** All tokens of one sign-in belong to a family. Reuse or sign-out closes that family; other
  devices stay signed in.
- **Only hashes are stored.** A copy of the database contains no usable token. The subject from the
  identity provider is not stored either: the account ID is a UUID derived from it.
- **Isolation.** An account ID comes only from a verified subject or a token hash, never from the request.
- **Erasure.** `deleteAccount` removes every row of the account in one transaction.

The code is in [`src/sessions.ts`](src/sessions.ts), the tables are in
[`migrations/0001_sessions.sql`](migrations/0001_sessions.sql).

## Why it is built this way

- **The database decides the race, not the code.** The obvious version reads the token, checks it and then
  writes. Between those steps a second request gets in. Here the check and the write are one statement, so
  there is no gap to protect and no lock to forget.
- **One value does two jobs.** The successor's hash, written into the old token, links the two tokens and
  also proves which request won. The next statements only look for that hash. No lock table is
  needed.
- **Used tokens are kept until they expire.** Deleting them would be simpler, but then a stolen token would
  look like an unknown one, and the theft would pass unnoticed.
- **Closing a session is one row.** Access tokens are checked against their family, so a sign-out works at
  once and does not wait 15 minutes for them to expire.
- **Cleaning up may fail.** Deleting expired rows happens after the new tokens are saved, and an error there
  is ignored. Otherwise a small database fault would sign out an honest user.

The price: every authenticated request reads the database. A self-contained token such as a JWT avoids
that, but cannot be cancelled at once.

## Use

```ts
const sessions = new Sessions(env.DB, env.ACCOUNT_NAMESPACE); // a UUID of your own, never changed later

const tokens = await sessions.login(verifiedSubject);
const accountId = await sessions.authenticate(request.headers.get("authorization"));
const next = await sessions.refresh(tokens.refresh_token);
await sessions.logout(next.refresh_token);
```

`login` trusts its argument. Verify the identity token first: signature, issuer, audience, expiry.

## Tests

```
npm ci
npm run check
```

21 tests and a type check. 17 run on Node's built-in SQLite. 4 run on the real local D1 engine
(workerd through Miniflare), with eight simultaneous refreshes of one token among them.

## Limits

- An honest client that sends the same refresh token twice, for example from two tabs or after a lost
  answer, is signed out on that device. The client must run one refresh at a time. There is no grace period.
- Rate limiting and the HTTP layer belong to the caller.
- Expired tokens are removed when the same account signs in or refreshes. Closed families stay as history.

## Where it comes from

Extracted and generalised from a larger private product. The code was written with AI coding agents
under my direction.

## Licence

[MIT](LICENSE)
