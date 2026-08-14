# Engines

Delimiters, sandbox mechanisms and escaping behaviour change between major versions.
Check an API name against the docs for the version you are pinned to before relying on
it; what does not change is the source-versus-context distinction in `SKILL.md`.

## Compile-a-string APIs — what to grep for

The single highest-value search in a codebase, because these are the calls that turn a
string into code:

| Engine | The call |
|---|---|
| Jinja2 | `Environment.from_string(...)`, Flask's `render_template_string(...)` |
| Django | `Template(...)` (`django.template.Template`) |
| Twig | `Twig\Environment::createTemplate(...)` |
| Go | `template.New(...).Parse(...)`, `Must(New(...).Parse(...))` |
| ERB | `ERB.new(...)` |
| Handlebars | `Handlebars.compile(...)`, `Handlebars.precompile(...)` |
| Freemarker | `new Template(name, new StringReader(src), cfg)` |
| Velocity | `Velocity.evaluate(...)`, `mergeTemplate` on a string source |
| Thymeleaf | `StringTemplateResolver` in the resolver chain |
| Razor | Runtime compilation via `RazorProjectEngine` / a templating add-on |

A `render(...)` that takes a *path* and a context is the safe shape. A call whose first
argument is a string built at runtime is the finding.

Also worth grepping: the template *name* argument. `render_template(x)`,
`{% include x %}`, `<#include x>` and a controller returning a view name derived from
input are all caller-chosen source.

## Delimiters

| Engine | Expression | Statement / directive | Raw output |
|---|---|---|---|
| Jinja2 / Django / Twig / Liquid | `{{ }}` | `{% %}` | `\|safe`, `\|raw` |
| Handlebars / Mustache | `{{ }}` | `{{# }}` | `{{{ }}}` |
| Go templates | `{{ }}` | `{{if}}`, `{{range}}` | `template.HTML`, `template.JS` |
| ERB | `<%= %>` | `<% %>` | `.html_safe`, `raw` |
| Freemarker | `${ }` | `<#... >` and `[#... ]` | `?no_esc` |
| Velocity | `$var`, `${var}` | `#set`, `#foreach`, `#if` | — |
| Thymeleaf | `${ }` variable, `*{ }` selection, `@{ }` URL, `#{ }` **message** | `th:*` attributes | `th:utext` |
| Razor | `@expr` | `@{ }` | `Html.Raw` |
| Ruby (plain interpolation) | `#{ }` | — | — |

Two traps in that table. Thymeleaf's `#{ }` resolves an i18n message key and does not
evaluate arithmetic, so a `#{7*7}` probe returns a missing-key marker and a tester
records a false negative — its evaluating forms are `${ }` and `*{ }`. And any engine
that supports custom delimiters (Jinja's `block_start_string` / `variable_start_string`,
Go's `Delims()`, a Twig lexer swap) defeats every metacharacter filter written against
the defaults.

## Escalation: RCE versus disclosure

SSTI escalates to remote code execution where the expression language can reach
arbitrary objects and call them — Jinja2, Twig, Freemarker, Velocity, ERB, Thymeleaf
(SpEL), and Razor all qualify. That is CWE-917 for the expression-language family
(SpEL, OGNL, JSP EL) and CWE-1336 generally.

Go's `text/template` and `html/template` are the useful counterexample: the action
language cannot construct arbitrary calls, so injection there means **context
disclosure and denial of service** rather than RCE — unless the program installed a
`FuncMap` that exposes something dangerous, which widens it back out. Treat a Go SSTI
as serious but differently shaped, and read the `FuncMap` before deciding.

`text/template` performs **no escaping at all**; `html/template` is the contextually
escaping one. Their APIs are near-identical, so swapping the import silently removes
every escape in the program. For anything rendered as HTML the import must be
`html/template`.

## Autoescape

Contextual escaping — different rules for HTML text, attributes, JavaScript, URL and
CSS — is Go `html/template`'s distinguishing feature, and Twig offers selectable
strategies. Jinja2 and Django autoescape for **HTML only**: there is no "JS context"
mode to enable, so a value interpolated into a `<script>` block is not protected by
autoescape being on, and needs a JSON-serialization step instead.

This is why the skill states autoescape as an XSS control: it changes what the template
prints, and SSTI is about what the template *is*.

## Sandboxes, and what they are worth

| Engine | Mechanism |
|---|---|
| Jinja2 | `jinja2.sandbox.SandboxedEnvironment` — blocks attributes it considers unsafe, including leading-underscore names, and gates operations through overridable `is_safe_attribute` / `is_safe_callable` hooks |
| Twig | The sandbox extension with a security policy allowlisting tags, filters, methods and properties |
| Smarty | Its own security-policy object |
| Handlebars | Compile options narrowing what a template may call — `knownHelpersOnly` restricts helper resolution; note that `strict` governs missing-field behaviour and is not a security setting |
| Liquid | Designed from the start for untrusted authors; the closest thing to a safe default in this table |

Every one of these has had documented escapes. The recurring shape is an attribute
chain the policy did not anticipate that leads back to a callable, or a filter that
performs formatting powerful enough to reach one. Treat a sandbox as raising the cost
of an attack, and put the controls that survive its failure — a minimal context, an
isolated renderer — behind it.

## The classic probes, and their limits

`{{7*7}}` returning `49` distinguishes evaluation from reflection, and it is worth
knowing that `{{7*'7'}}` discriminates further: a Python-family engine returns
`7777777` (string repetition) where a PHP-family one returns `49`.

The much-quoted Jinja payload `{{''.__class__.__mro__[1].__subclasses__()}}` is worth
understanding rather than copying. `__subclasses__()` *enumerates* classes, which is
disclosure; reaching execution needs a further index into a specific subclass's
`__init__.__globals__`, and that index differs per interpreter build and per imported
module set. Any payload with a hardcoded numeric index is environment-specific. The MRO
index is likewise interpreter-dependent.

For confirming a finding rather than exploiting it, arithmetic evaluation is sufficient
evidence and does not require reaching a callable. `dynamic-verification` owns the
oracle: the product must appear as a standalone value with the expression gone, because
"the response contains 49" also matches a price or an id.

## Denial of service

The engines differ in what they let a template do, but every one of them lets a
template repeat. Attacker-influenced iteration counts, deep `include`/`extends` chains,
and recursive macro expansion all turn one request into unbounded output.

Go's `range` action iterates arrays, slices, maps and channels, and — since integer
ranging entered the language in Go 1.22 — an integer as well (verified on Go 1.25:
`{{range .N}}` with an `int` field executes without error). So an attacker-chosen
count is a live denial-of-service input in Go templates too, not only in the engines
with a `range(n)` helper.

Where the loop count comes from a collection, the bound belongs on the collection
before it reaches the context. Where the engine offers a numeric range helper, the
bound belongs on the number. Either way the durable control is a cap on total rendered
output size and a wall-clock timeout on the render, because those hold regardless of
which construct was used to blow it up.

## `include` as a file-read primitive

`{% include %}`, `<#include >`, `{{> partial}}` and their equivalents resolve a name
against a loader, and a loader is usually a filesystem. A user-controlled include name
reads files the process can read, and a code-execution sandbox does not necessarily
close it — the sandbox restricts the expression language, not the template loader.
Constrain the loader to a directory and allowlist the names.
