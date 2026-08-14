# Safe query construction, per framework

The verified form for each framework this skill names. Read this when you need the
exact call rather than the principle — SKILL.md carries the rule, this carries the
syntax.

## Placeholder styles are not interchangeable

The placeholder is decided by the driver, not by you. Using the wrong one produces a
syntax error, which is safe; *replacing* it with string formatting produces a working
query, which is not.

| Driver / database | Placeholder |
|---|---|
| PostgreSQL (`pq`, `pgx`, `node-postgres`) | `$1`, `$2` |
| MySQL, SQLite, JDBC | `?` |
| Oracle, SQLAlchemy `text()` | `:name` |
| SQL Server (`Microsoft.Data.SqlClient`) | `@name` |
| Python DB-API (Django, psycopg2) | `%s` — a **parameter marker**, not `%`-formatting |

## Python

**SQLAlchemy 2.x — structured (preferred):**
```python
stmt = select(User).where(User.email == email)
result = session.execute(stmt)
```

**SQLAlchemy 2.x — textual, when raw SQL is genuinely needed:**
```python
session.execute(
    text("SELECT * FROM users WHERE id = :id"),
    {"id": user_id},
)
```
`text()` must contain the whole statement. `text(":id")` is a bare bind expression,
not a query.

**Django — ORM:**
```python
User.objects.filter(email=email)
```

**Django — raw, with params:**
```python
User.objects.raw("SELECT * FROM users WHERE email = %s", [email])

with connection.cursor() as cursor:
    cursor.execute("SELECT * FROM users WHERE email = %s", [email])
```
The `%s` stays unquoted and the value goes in the params list. Quoting it
(`'%s'`) or building the string with `%` breaks the binding.

## JavaScript / TypeScript

**Prisma — structured:**
```ts
await prisma.user.findMany({ where: { email } })
```

**Prisma — raw.** The tagged-template form parameterizes; the `Unsafe` variants take
a plain string and do not:
```ts
await prisma.$queryRaw`SELECT * FROM users WHERE email = ${email}`   // parameterized
await prisma.$queryRawUnsafe(`SELECT * FROM users WHERE email = '${email}'`)  // injectable
```

**Sequelize — structured:**
```ts
await User.findAll({ where: { email } })
```

**Sequelize — raw.** Two documented mechanisms, and they differ: `replacements` is
escaped by Sequelize and inlined before the query is sent, `bind` is sent to the
driver as a real bind parameter.
```ts
await sequelize.query("SELECT * FROM users WHERE email = :email",
  { replacements: { email }, type: QueryTypes.SELECT })

await sequelize.query("SELECT * FROM users WHERE email = $email",
  { bind: { email }, type: QueryTypes.SELECT })
```

**node-postgres:**
```ts
await client.query("SELECT * FROM users WHERE id = $1", [id])
```

## Go

```go
row := db.QueryRowContext(ctx, "SELECT email FROM users WHERE id = $1", id)   // pq / pgx
row := db.QueryRowContext(ctx, "SELECT email FROM users WHERE id = ?", id)    // MySQL
```

## Java

```java
try (PreparedStatement ps =
        conn.prepareStatement("SELECT email FROM users WHERE id = ?")) {
    ps.setLong(1, id);
    try (ResultSet rs = ps.executeQuery()) { ... }
}
```

## .NET

```csharp
using var cmd = new SqlCommand("SELECT email FROM users WHERE id = @id", conn);
cmd.Parameters.Add("@id", SqlDbType.Int).Value = id;
```
Prefer the typed `Add` over `AddWithValue` — the latter infers the parameter type from
the value, which can force a conversion that defeats an index or changes comparison
semantics.

## Structure that cannot be bound

Identifiers and sort direction are not values and no driver will bind them. Map the
external input to a fixed set you control:

```python
SORT_COLUMNS = {"created": "created_at", "name": "display_name"}
SORT_DIR = {"asc": "ASC", "desc": "DESC"}

column = SORT_COLUMNS[params.get("sort", "created")]      # KeyError on anything else
direction = SORT_DIR[params.get("dir", "asc")]
cursor.execute(f"SELECT * FROM users ORDER BY {column} {direction} LIMIT %s", [limit])
```

The f-string here is safe **only** because both interpolated values came out of a
lookup table and nothing user-supplied can reach it. The limit is still a bind
parameter.

## NoSQL

A document query is a structure. The injection is not a quote break — it is a value
position being replaced by an operator.

```js
// injectable: the request body decides the shape
db.users.findOne({ email: req.body.email, password: req.body.password })
// with body {"email":"a@b.c","password":{"$ne":null}} the password check matches anything

// safe: coerce to the expected scalar type before it reaches the filter
db.users.findOne({ email: String(req.body.email), password: String(req.body.password) })
```

Type coercion (or schema validation at the boundary) is the fix. Server-side
JavaScript evaluation — `$where`, `mapReduce`, `$accumulator` — has no safe form over
untrusted input and should be disabled.
