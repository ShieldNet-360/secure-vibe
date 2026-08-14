# .NET deserialization — vendor status

## `BinaryFormatter`

Microsoft's position is stronger than "avoid": `BinaryFormatter` is insecure and
**cannot be made secure**. It is documented as obsolete, and from .NET 9 the in-box
implementation throws when used.

This matters for how a finding is written. The remediation is not "add a
`SerializationBinder`" or "wrap it in a MAC" — it is *replace the format*. A binder
narrows the type graph, which is defense in depth against one exploitation path, not
a control that makes the serializer safe.

## The same family

Microsoft lists these alongside it as dangerous for object-graph deserialization
across a trust boundary:

- `NetDataContractSerializer`
- `SoapFormatter`
- `LosFormatter`
- `ObjectStateFormatter`

`LosFormatter` and `ObjectStateFormatter` are the ASP.NET ViewState path — a
particularly common route, because ViewState arrives from the client by design and is
only safe when the ViewState MAC and encryption are both on and the machine key is
not disclosed.

## Safe replacements

- `System.Text.Json` for plain data.
- `DataContractSerializer` / `XmlSerializer` **with known, expected types** — these
  bind to a declared contract rather than to a class name in the payload.
- Protobuf or MessagePack with an explicit type map for cross-service payloads.

`KnownTypeAttribute` is a contract declaration, not a general security allowlist —
it is not the .NET equivalent of Jackson's `PolymorphicTypeValidator`, and describing
it that way overstates what it does.

## `TypeNameHandling` in Json.NET

`JsonSerializerSettings.TypeNameHandling` set to anything other than `None` embeds and
resolves .NET type names from the payload. That is the same property as Jackson's
class-name polymorphism, with the same consequence: untrusted input selects the type
that gets constructed. Constrain it with a `SerializationBinder` that allows only the
expected types, or avoid it.
