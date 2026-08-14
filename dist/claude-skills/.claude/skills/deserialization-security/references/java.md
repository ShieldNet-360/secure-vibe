# Java deserialization — current APIs and version gates

Every statement below is version-scoped. Check the installed version before applying
one; the defaults in this area have moved more than once.

## `ObjectInputStream`

The base primitive. `readObject()` instantiates whatever class the stream names, and
runs that class's `readObject` / `readResolve` side effects while doing it.

There is no configuration that makes it safe for attacker-controlled bytes. The
available hardening is **filtering**, which reduces the reachable object graph:

```java
ObjectInputFilter filter = ObjectInputFilter.Config.createFilter(
    "com.example.dto.*;java.base/*;!*");   // allowlist, then reject everything else
ois.setObjectInputFilter(filter);
```

A filter can constrain: permitted class names, maximum array length, maximum graph
depth, maximum reference count, maximum stream bytes.

**A filter is not a sandbox.** It decides what may be *constructed*. It does not
remove filesystem, network, subprocess or reflection capability from code that does
get constructed. If you need execution isolation, isolate the process.

## Jackson polymorphic typing

The enum is `ObjectMapper.DefaultTyping`, with values `JAVA_LANG_OBJECT`,
`OBJECT_AND_NON_CONCRETE`, `NON_CONCRETE_AND_ARRAYS`, `NON_FINAL`, and — in newer
releases — `EVERYTHING`.

`enableDefaultTyping()` is the old surface and is deprecated. The modern replacement
constrains subtypes explicitly:

```java
PolymorphicTypeValidator ptv = BasicPolymorphicTypeValidator.builder()
    .allowIfSubType("com.example.dto.")
    .build();
mapper.activateDefaultTyping(ptv, DefaultTyping.NON_FINAL);
```

`@JsonTypeInfo(use = Id.CLASS)` embeds the fully qualified class name in the payload.
That is not a vulnerability on its own — it becomes one when the payload is untrusted
*and* subtype resolution is unconstrained. Constrain it with a `PolymorphicTypeValidator`
or use `Id.NAME` with an explicit `@JsonSubTypes` list.

The property that matters: **can the payload name a class the application did not
expect?** Not: which annotation was used.

## SnakeYAML

Older releases: `new Yaml()` used a constructor that could instantiate arbitrary
types, and the guidance was to pass `SafeConstructor` explicitly.

Current releases configure restrictions through `LoaderOptions` and are far more
conservative by default — no custom classes without opt-in. So "`new Yaml()` is
always a finding" is stale as a universal rule.

Check the resolved SnakeYAML version. The invariant that does not age: untrusted YAML
must not be able to construct arbitrary global types.

```java
Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions()));
```

## XStream

XStream moved to **whitelist-by-default** in 1.4.18. Before that it accepted any type
and required manual denial.

The current security API is a permission model, not a method called `Whitelist`:

```java
XStream xs = new XStream();
xs.addPermission(NoTypePermission.NONE);          // start from deny-all
xs.allowTypes(new Class[]{ Order.class, LineItem.class });
xs.allowTypesByWildcard(new String[]{ "com.example.dto.**" });
```

On a current version, code that simply constructs `new XStream()` and parses is not
automatically the old finding — verify the version and whether the default permissions
were widened.

## XMLDecoder

`java.beans.XMLDecoder` executes method calls encoded in the XML. It is not a parser
with a dangerous mode; executing the document *is* its purpose. Never point it at
untrusted input. (This is the primitive behind the WebLogic RCE class.)
