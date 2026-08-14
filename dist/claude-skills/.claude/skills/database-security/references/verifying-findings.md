# Verifying a database-security finding

Read this when a scan or review has flagged a query path — raw string-building,
an ORM `.raw()` or `text()` with interpolation, or a superuser connection
string — and you need to know whether it is real.

## 1. Confirm it's real — probe the field that reaches the sink

Send the payload through the exact input that reaches the query, not a
neighbouring one.

| Situation | Payload | Real hit |
|---|---|---|
| Auth or filter parameter | `' OR '1'='1`, `'; DROP--` | Auth bypass, or extra/all rows returned |
| Output is hidden | **Postgres** `' OR pg_sleep(5)--` · **MySQL** `' OR SLEEP(5)--` · **NoSQL `$where`** `'+sleep(5)+'` | ~5s delay |
| Any | Any of the above | A SQL error echoed back to the client |

The time-based payload exists for the case where you cannot see the result. If
the response takes five seconds, the string reached the engine — that is the
whole signal, and it works even when the endpoint returns nothing useful.

**False positives:**

- The input is already **bound via a parameter marker**. Django and SQLAlchemy
  `%s` placeholders are parameter binding, not string formatting — they look
  like interpolation and are safe.
- The interpolated token is an **allowlisted identifier** (a column or table
  name checked against a fixed set), not a value.

**Privilege findings need their own probe.** Connect as the application user and
attempt a `DELETE`, `DROP`, or DDL statement it should not be able to run. A
real hit succeeds. Reading the grant table is not the same as testing it.

## 2. Fix, then lock it with a regression test

Unit or integration is the developer's call. Assert the injection payload yields
a *secure* outcome, and that a benign value still works:

| Input | Expected |
|---|---|
| Injection payload | Zero rows, or auth denied |
| Time-based payload | No delay |
| The query itself | A parameterized query object — not a built string |
| A real username or id | Its correct single row, still returned |
| App user attempting DDL | Denied |

Asserting on the *query object* rather than the result is the stronger test: it
fails at the moment someone reintroduces string-building, instead of waiting for
a payload that happens to slip through.

Commit it to CI so the guard cannot be silently dropped in a later refactor.
