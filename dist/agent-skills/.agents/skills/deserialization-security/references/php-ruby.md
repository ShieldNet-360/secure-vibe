# PHP and Ruby deserialization

## PHP `unserialize()`

The PHP serialized format encodes class names and property values. On unserialize, the
object's magic methods run — `__wakeup`, `__unserialize`, `__destruct`, `__toString`,
`__call`. A gadget chain strings those together, and the classes involved come from
whatever the application and its dependencies have autoloaded.

Never call it on cookie, POST, GET, or any request-derived data.

The `allowed_classes` option narrows the graph:

```php
unserialize($data, ['allowed_classes' => false]);            // data only, no objects
unserialize($data, ['allowed_classes' => [Order::class]]);   // explicit allowlist
```

`allowed_classes => false` is genuinely useful — it turns the call into a data-only
parse. But if the input is untrusted and you only need data, `json_decode` is the
better answer, because it removes the primitive rather than constraining it.

Note the destructor path: `__destruct` on a rejected class can still run in some
configurations, so an allowlist is defense in depth, not a proof.

## Ruby `Marshal.load`

Reconstructs arbitrary Ruby objects. Treat anything outside the current process as
untrusted — a cache entry, a queue message, a database column, a cookie.

There is no safe-mode equivalent; the remediation is a different format.

## Ruby Psych / `YAML.load`

The version boundary that matters is **Psych 4.0**, not a vague "old Psych":

- **Before 4.0** — `YAML.load` behaved as what is now `unsafe_load`: it could
  construct arbitrary objects.
- **From 4.0** — `load` calls `safe_load` semantics, permitting only a restricted set
  of classes; the permissive behaviour moved to the explicitly named `unsafe_load`.

So on a current Psych, `YAML.load(untrusted)` is not automatically the historical
finding — and `YAML.unsafe_load(untrusted)` always is. Resolve the installed version
before judging.

```ruby
YAML.safe_load(data, permitted_classes: [Date])   # explicit, version-independent
```

## Rails session cookies

Rails' default cookie serializer for new applications is `:json`; `Marshal` is a
compatibility and migration story rather than the current default. Signed and
encrypted cookie jars gate the deserializer with a MAC, which is why the Marshal
configuration was tolerable at all.

Because the behaviour depends on the Rails generation and on
`config.action_dispatch.cookies_serializer`, read the application's configuration
rather than assuming either default.
