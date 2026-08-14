# Turning off developer error pages, per framework

The environment name is not the switch. Every framework here has a *separate*
setting — or a separate piece of pipeline wiring — that decides whether an unhandled
exception renders a developer page. Reading `ENV == "production"` tells you which
branch a template took; it does not by itself install a production error handler.

That distinction matters because the four snippets below look interchangeable and are
not. An agent that sees them side by side will assume they are the same kind of
statement and generate the wrong one.

## Rails

```ruby
# config/environments/production.rb
config.consider_all_requests_local = false   # ← the switch
```

`consider_all_requests_local` is what controls whether Rails renders the detailed
exception page or the public error page. `Rails.env.production?` is a **predicate
that reads the environment** — it answers a question, it does not configure
anything, and code that "disables error pages" by calling it does nothing.

Related, and separate:

- `config.action_dispatch.show_exceptions` — controls whether the exception
  middleware renders a response or re-raises. Its accepted values have changed
  across Rails majors; check the version.
- `config.exceptions_app` — lets you route exceptions to your own app (commonly the
  routes file) instead of the default static pages.

## ASP.NET Core

```csharp
if (app.Environment.IsDevelopment())
    app.UseDeveloperExceptionPage();
else
    app.UseExceptionHandler("/error");   // ← the wiring that matters
```

Setting `ASPNETCORE_ENVIRONMENT=Production` changes which branch the default template
takes, but on its own it does not install an error handler — it just means the
developer page is not added. If you are generating the pipeline yourself, the
`UseExceptionHandler` call is the thing that has to exist.

`UseStatusCodePages` is a separate concern (status-code bodies), not exception
handling.

## Flask

```python
app.run(debug=False)          # or: no FLASK_DEBUG in the environment
```

`DEBUG = False` describes the correct state, but do not rely on assigning
`app.config["DEBUG"]` from inside application code: debug behaviour may already have
been decided when the CLI started the app, so a late assignment can be ignored.

The Werkzeug debugger executes arbitrary Python from the browser. Its PIN is a
speed bump, not a security boundary — do not treat "the debugger is PIN-protected"
as a mitigation for exposure.

## Django

```python
DEBUG = False
ALLOWED_HOSTS = ["example.com"]   # required once DEBUG is off
```

Django is the one case where the flag really is the switch. Note the coupling:
`ALLOWED_HOSTS` must be populated or the app refuses requests with `DEBUG = False`,
which is a common reason someone flips `DEBUG` back on "temporarily".

## Express / Node

There is no framework default to disable — the risk is an error middleware that
serialises the error object:

```js
// leaks stack, and often the SQL that caused it
app.use((err, req, res, next) => res.status(500).json({ error: err }))

// sanitized
app.use((err, req, res, next) => {
  req.log.error({ err, correlationId: req.id })
  res.status(500).json({ code: "INTERNAL", correlationId: req.id })
})
```

Also remove the framework banner: `app.disable("x-powered-by")`. Response-header
hardening in general belongs to `frontend-security`.

## What to check, regardless of framework

1. Is there a production error handler *installed*, not merely a development one
   omitted?
2. Does the error response body derive from the exception object at all? If it does,
   any future exception type can leak whatever it carries.
3. Does the correlation ID in the response match the one in the log entry? Without
   that, "the details are in the logs" is not actually true for the person reading
   the response.
