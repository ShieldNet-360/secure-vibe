# Disabling DTDs and external entities, per platform

An XML parser that resolves external entities will read local files and issue
outbound requests on the document's instruction. That is XXE (CWE-611), and it needs
no gadget chain — the parser doing its documented job is the exploit.

Two related abuses come from the same feature: **billion laughs** (nested internal
entities expanding to gigabytes) and **XInclude** (file and URL inclusion without a
DTD at all). Disabling DTD processing entirely addresses all three; disabling only
external entities leaves entity expansion open.

Prefer **disallow DTDs outright** over enumerating individual features. It is one
setting, and it fails closed.

## Java (JAXP — DocumentBuilderFactory, SAXParserFactory, XMLInputFactory)

```java
DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
dbf.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
dbf.setXIncludeAware(false);
dbf.setExpandEntityReferences(false);
```

`disallow-doctype-decl` is the one that matters; the rest are belt-and-braces for
parsers that do not honour it. `XMLConstants.FEATURE_SECURE_PROCESSING` limits
expansion but does not by itself stop external entity resolution.

For StAX: `factory.setProperty(XMLInputFactory.SUPPORT_DTD, false)`.

`TransformerFactory` and `SchemaFactory` need
`setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "")` and
`ACCESS_EXTERNAL_SCHEMA, ""` — they are separate surfaces and are routinely missed.

## Python

`defusedxml` is the answer; it is a drop-in wrapper over the stdlib parsers.

```python
from defusedxml.ElementTree import fromstring
```

The stdlib `xml.etree.ElementTree` does not expand external entities, but
`xml.dom.minidom`, `xml.sax` and `lxml` can. For lxml:

```python
parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)
etree.fromstring(data, parser)
```

## .NET

`XmlReader` is safe by default in current .NET — `DtdProcessing` defaults to
`Prohibit`. The risk is code that opts back in:

```csharp
var settings = new XmlReaderSettings {
    DtdProcessing = DtdProcessing.Prohibit,
    XmlResolver = null,
};
```

Legacy `XmlDocument` and `XmlTextReader` on old framework versions defaulted to
resolving; setting `XmlResolver = null` is the fix there.

## PHP

Modern libxml (2.9+) disables external entity loading by default. The finding is code
that re-enables it:

```php
libxml_set_external_entity_loader(null);   // belt and braces
// the anti-pattern: LIBXML_NOENT, or libxml_disable_entity_loader(false)
```

`LIBXML_NOENT` substitutes entities — despite the name it *enables* the behaviour you
want off.

## Ruby

Nokogiri does not load external entities by default. The finding is
`Nokogiri::XML(data) { |c| c.noent }` or an explicit `NOENT` parse option.

## Where the request lands

When an XXE fires, the parser makes an outbound request from the server, to a
destination the attacker chose — cloud metadata endpoints, internal admin services,
an attacker-controlled collector for blind exfiltration. `ssrf-prevention` owns the
egress side; harden it there as well as disabling entities here.
