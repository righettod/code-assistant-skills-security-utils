---
name: secure-json-parsing
description: Generate secure JSON parsing code. Enforces secure parsing of JSON content. Invoke when writing any JSON parsing related code.
allowed-tools: Read Grep Glob
metadata:
  category: security
  security-considerations:
    - Cover parsing and resource exhaustion limits only. Business validation of the parsed data (schema, ranges, allow-lists) must be applied separately after parsing.
    - The limits defined are strict defaults, they must be adjusted only if the use case requires it and only with an explicit upper bound.
---

# Secure JSON Parsing Code Generation Rules

Apply **all** rules below when generating or reviewing any code related to json content parsing.

## 1. Resource Exhaustion / Polymorphic Deserialization / Strict Parsing Prevention (CRITICAL)

- ALWAYS limit the size of the JSON input to prevent memory exhaustion (reject inputs larger than 1 MB), and enforce the limit while reading the input stream instead of after loading it fully in memory.
- ALWAYS limit the time allowed to read and parse the input (reject after 5 seconds) and ALWAYS configure a read timeout on the underlying input source, to prevent slow-read attacks.
- ALWAYS limit the nesting depth of arrays and objects (reject depth greater than 32).
- ALWAYS limit the number of elements of every array (reject more than 100 elements).
- ALWAYS limit the number of properties of every object (reject more than 100 properties).
- ALWAYS limit the total number of tokens of the document, where a token is a structural symbol, a property name or a scalar value (reject more than 5000 tokens).
- ALWAYS enforce the depth and collections limits with an iterative (non-recursive) token-based pass executed before the content reaches any binding step or any parser that cannot enforce these limits by itself, and NEVER rely on character counting to track the structure.
- ALWAYS limit the length of every string value (reject more than 1000 characters), every property name (reject more than 256 characters) and every number (reject more than 100 characters).
- ALWAYS accept only UTF-8 encoded input and reject invalid byte sequences and a byte order mark.
- ALWAYS reject objects containing duplicate property names.
- ALWAYS reject non-standard syntax (comments, trailing commas, single quotes, unquoted names, NaN and Infinity) and any content after the root value.
- ALWAYS bind the content to an explicit, expected data type and NEVER to a generic or polymorphic type, and NEVER enable type information embedded in the content (default typing) to select the class to instantiate.
- ALWAYS reject unknown properties when binding the content to a data type.
- ALWAYS reject type coercion (a string where a number or a boolean is expected, and the reverse), reject missing required properties and reject null values for non-nullable fields, instead of applying implicit conversions or defaults.
- NEVER merge parsed content into an existing object or map: bind it to a new instance and copy only the explicitly allowed fields, and ALWAYS reject the property names `__proto__`, `constructor` and `prototype`.
- ALWAYS bind numbers to bounded types (never to arbitrary-precision types unless the use case requires it), and reject out-of-range values and fractional values for integer fields, because a short number such as an extreme exponent can still be costly to convert.
- ALWAYS fail closed on any violation and NEVER return the parser error details to the caller.

```java
// BAD: no size limit / no depth limit / no collection limit / no scalar limit / no timeout / no encoding check / duplicates accepted / lenient syntax / polymorphic typing enabled / generic type binding / unknown properties ignored / numbers not bounded / type coercion / merge into an existing object / parser error leaked
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.jsontype.impl.LaissezFaireSubTypeValidator;
import java.io.FileInputStream;
import java.io.InputStream;

class UserProfile { public String name; public int age; public boolean admin; }
InputStream inputStream = new FileInputStream("data.json");
UserProfile profile = new UserProfile();
ObjectMapper mapper = new ObjectMapper();
mapper.activateDefaultTyping(LaissezFaireSubTypeValidator.instance, ObjectMapper.DefaultTyping.EVERYTHING);
mapper.configure(JsonParser.Feature.ALLOW_COMMENTS, true);
mapper.configure(JsonParser.Feature.ALLOW_TRAILING_COMMA, true);
mapper.configure(JsonParser.Feature.ALLOW_SINGLE_QUOTES, true);
mapper.configure(JsonParser.Feature.ALLOW_NON_NUMERIC_NUMBERS, true);
try {
    byte[] body = inputStream.readAllBytes();
    Object data = mapper.readValue(body, Object.class);
    System.out.println(data);
    mapper.readerForUpdating(profile).readValue(body);
} catch (Exception e) {
    return "Invalid JSON: " + e.getMessage();
}

// GOOD: size and time limited while reading / strict UTF-8 / depth, collections, tokens and scalars limited / duplicates rejected / strict syntax / no default typing / explicit data type / unknown properties rejected / no coercion / no merge / reserved names rejected / bounded numbers / generic error
import com.fasterxml.jackson.core.JsonFactory;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.core.StreamReadConstraints;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.MapperFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URLConnection;
import java.nio.ByteBuffer;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Set;
import java.util.concurrent.TimeUnit;

int MAX_JSON_SIZE_BYTES = 1 * 1024 * 1024; // 1 MB
int MAX_NESTING_DEPTH = 32;
int MAX_ARRAY_ELEMENTS = 100;
int MAX_OBJECT_PROPERTIES = 100;
int MAX_TOTAL_TOKENS = 5000;
int MAX_STRING_LENGTH = 1000;
int MAX_NAME_LENGTH = 256;
int MAX_NUMBER_LENGTH = 100;
int MAX_PROCESSING_TIME_SECONDS = 5;
int READ_TIMEOUT_MILLIS = 5000;
Set<String> RESERVED_NAMES = Set.of("__proto__", "constructor", "prototype");

// Bounded data type used for the binding (integer fields reject fractional and out-of-range values)
record UserRequest(String name, int age) {}
class UserProfile { public String name; public int age; public boolean admin; }

// Strict parser (requires Jackson 2.16 or later for maxDocumentLength): depth and scalar limits enforced by the parser, duplicates rejected, non-standard syntax (comments, trailing commas, single quotes, unquoted names, NaN, Infinity) is disabled by default and must not be enabled
StreamReadConstraints constraints = StreamReadConstraints.builder().maxNestingDepth(MAX_NESTING_DEPTH).maxStringLength(MAX_STRING_LENGTH).maxNameLength(MAX_NAME_LENGTH).maxNumberLength(MAX_NUMBER_LENGTH).maxDocumentLength(MAX_JSON_SIZE_BYTES).build();
JsonFactory factory = JsonFactory.builder().streamReadConstraints(constraints).enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION).build();

// Reject unknown properties, fractional values for integer fields, scalar coercion, null and missing required properties and any content after the root value, no default typing is activated
ObjectMapper mapper = JsonMapper.builder(factory).enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES).enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS).disable(DeserializationFeature.ACCEPT_FLOAT_AS_INT).disable(MapperFeature.ALLOW_COERCION_OF_SCALARS).enable(DeserializationFeature.FAIL_ON_NULL_FOR_PRIMITIVES).enable(DeserializationFeature.FAIL_ON_NULL_CREATOR_PROPERTIES).enable(DeserializationFeature.FAIL_ON_MISSING_CREATOR_PROPERTIES).build();

try {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(MAX_PROCESSING_TIME_SECONDS);
    // The input source must enforce its own read timeout because a blocked read never reaches the deadline checks below
    URLConnection connection = URI.create("https://example.com/data.json").toURL().openConnection();
    connection.setConnectTimeout(READ_TIMEOUT_MILLIS);
    connection.setReadTimeout(READ_TIMEOUT_MILLIS);
    InputStream inputStream = connection.getInputStream();
    // Read in chunks and stop as soon as the size or the time limit is exceeded, without loading an oversized input in memory
    ByteArrayOutputStream buffer = new ByteArrayOutputStream();
    byte[] chunk = new byte[8192];
    int read;
    while ((read = inputStream.read(chunk)) != -1) {
        if (System.nanoTime() > deadline) {
            throw new IOException("Input too slow");
        }
        buffer.write(chunk, 0, read);
        if (buffer.size() > MAX_JSON_SIZE_BYTES) {
            throw new IOException("Input too large");
        }
    }
    byte[] jsonBytes = buffer.toByteArray();
    // Strict UTF-8 decoding: invalid byte sequences are rejected and a byte order mark is rejected
    String json = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(jsonBytes)).toString();
    if (json.startsWith("\uFEFF")) {
        throw new IOException("Byte order mark not allowed");
    }
    // Iterative token-based pass (no recursion): limit the depth, the collections sizes and the total number of tokens before any object is created, so the limits hold even with a parser unable to enforce them
    // Each entry of the stack is {current count, maximum allowed count, 1 if array or 0 if object}
    Deque<int[]> containers = new ArrayDeque<>();
    int totalTokens = 0;
    try (JsonParser parser = factory.createParser(json)) {
        JsonToken token;
        while ((token = parser.nextToken()) != null) {
            if (++totalTokens > MAX_TOTAL_TOKENS) {
                throw new IOException("Too many tokens");
            }
            if (System.nanoTime() > deadline) {
                throw new IOException("Processing too slow");
            }
            if (token == JsonToken.FIELD_NAME && RESERVED_NAMES.contains(parser.currentName())) {
                throw new IOException("Reserved property name");
            }
            if (token == JsonToken.END_ARRAY || token == JsonToken.END_OBJECT) {
                containers.pop();
                continue;
            }
            // An array element is counted at its first token, an object property is counted at its name
            boolean inArray = !containers.isEmpty() && containers.peek()[2] == 1;
            if (!containers.isEmpty() && (token == JsonToken.FIELD_NAME || inArray)) {
                int[] current = containers.peek();
                if (++current[0] > current[1]) {
                    throw new IOException("Too many elements");
                }
            }
            if (token == JsonToken.START_ARRAY) {
                containers.push(new int[] { 0, MAX_ARRAY_ELEMENTS, 1 });
            } else if (token == JsonToken.START_OBJECT) {
                containers.push(new int[] { 0, MAX_OBJECT_PROPERTIES, 0 });
            }
            if (containers.size() > MAX_NESTING_DEPTH) {
                throw new IOException("Too deep");
            }
        }
    }
    // Bind to an explicit data type, never to Object or to a polymorphic base type
    UserRequest data = mapper.readValue(json, UserRequest.class);
    // Never merge into an existing object: use a new instance and copy only the explicitly allowed fields
    UserProfile profile = new UserProfile();
    profile.name = data.name();
    profile.age = data.age();
} catch (IOException e) {
    // Log the details server-side with a sanitized message, return a generic error to the caller
    return "Invalid JSON input";
}
```

## 2. Output Checklist

Before finalizing generated code, verify:

- [ ] JSON input size is limited to 1 MB while reading the input, before parsing.
- [ ] Reading and parsing time is limited to 5 seconds and the input source has a read timeout.
- [ ] Nesting depth is limited to 32.
- [ ] Depth and collections limits are enforced by an iterative token-based pass before binding, not by character counting and not only by the downstream parser.
- [ ] Every array is limited to 100 elements.
- [ ] Every object is limited to 100 properties.
- [ ] The total number of tokens is limited to 5000.
- [ ] String values are limited to 1000 characters, property names to 256 characters and numbers to 100 characters.
- [ ] Only UTF-8 input is accepted, invalid byte sequences and a byte order mark are rejected.
- [ ] Duplicate property names are rejected.
- [ ] Non-standard syntax and content after the root value are rejected.
- [ ] Binding targets an explicit data type, with no generic type, no polymorphic type and no default typing.
- [ ] Unknown properties are rejected.
- [ ] Type coercion, missing required properties and null values for non-nullable fields are rejected.
- [ ] Parsed content is never merged into an existing object and the property names `__proto__`, `constructor` and `prototype` are rejected.
- [ ] Numbers are bound to bounded types, out-of-range and fractional values for integer fields are rejected.
- [ ] Failures are handled fail closed and parser error details are NOT returned to the caller.

## References

- [Deserialization Cheat Sheet from OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html).
- [Deserialization of Untrusted Data (CWE-502) from MITRE](https://cwe.mitre.org/data/definitions/502.html).
- [Uncontrolled Recursion (CWE-674) from MITRE](https://cwe.mitre.org/data/definitions/674.html).
- [Stack overflow error caused by progsbase parsing of untrusted JSON String from GitHub](https://github.com/InductiveComputerScience/pbJson/issues/2).
- [Allocation of Resources Without Limits or Throttling (CWE-770) from MITRE](https://cwe.mitre.org/data/definitions/770.html).
- [The JavaScript Object Notation (JSON) Data Interchange Format - RFC 8259 from IETF](https://www.rfc-editor.org/rfc/rfc8259).
- [OWASP JSON sanitizer from GitHub](https://github.com/OWASP/json-sanitizer).
- [Improper offset validation on malformed JSON causing denial of service (CVE-2026-32285) from NVD](https://nvd.nist.gov/vuln/detail/cve-2026-32285).
