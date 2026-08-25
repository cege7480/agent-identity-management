# OpenA2A.Aim.Atx

Offline verification of ATX (Agent Trust eXtension) credentials for .NET, byte-compatible
with the Go, Python, TypeScript and Java reference verifiers.

No network, no `api.oa2a.org`, no AIM server: trust anchors are injected and everything
happens in-process. That is the whole point — a credential can be checked where it is
presented.

```csharp
var anchors = new AtxTrustAnchors(
    TrustedIssuers: ["did:opena2a:authority:opena2a.org"],
    PublicKeys: [new AtxPublicKey("Ed25519", issuerPublicKeyHex, "did:opena2a:authority:opena2a.org#key-1")]);

var result = new LocalAtxVerifier(anchors).Verify(credentialJsonBytes);

if (!result.Valid)
{
    log.Warn("rejected: {Category} {Reason}", result.RejectCategory, result.Reason);
    return;
}

// v1.0 capabilities are NOT covered by the signature; v1.1's are. Check before trusting them.
if (result.Context!.SignedCapabilities && result.Context.Capabilities.Contains("write:owned"))
{
    ...
}
```

## Verify from BYTES, not from an object

`Verify(ReadOnlySpan<byte>)` runs a strict pre-parse that rejects a duplicate object member
at any depth — including case-variant duplicates that a lenient deserializer folds together.
`Verify(Atx)` cannot do that: by the time an `Atx` exists, the duplicates are already gone.
Reach for the object overload only when you never had the bytes.

## Scope

Ed25519 is verified fully. ML-DSA-65 presence is **recorded** in
`AtxVerificationResult.MldsaPresent` but not verified — matching the TypeScript and Python
reference verifiers and the Java SDK. A caller that requires post-quantum coverage can see
that it did not get it, which is the point of surfacing the flag rather than ignoring the
signature.

## Targets

`net10.0` and `net8.0`. `netstandard2.0` was attempted and dropped: `System.Text.Json` is
absent from its reference assemblies, and the strict parse is built on `Utf8JsonReader`.

.NET 8's LTS support ends **2026-11-10**, so that target is a short courtesy rather than a
long-term commitment; drop it once consumers have moved.

## Conformance

The 20 fixtures under `tests/OpenA2A.Aim.Atx.Tests/atx-fixtures/` are verbatim copies of
`atx-conformance/fixtures`, byte-identical to the Java SDK's copy, carrying pinned Ed25519
signatures and issuer keys. CI byte-compares the two copies, so a drift in either is a
failure rather than a silent divergence in what "conformant" means.

`CanonicalizerTests` additionally pins `V11_BASELINE_CANONICAL_HEX` — all 921 bytes of the
baseline TBS — transcribed from the Java SDK, which took it from `@opena2a/atx-verify`.

## What this does NOT prove

- **Agreement is with the vendored fixtures and pinned hex**, and therefore with the
  reference verifiers only transitively.
- **The `declaredPurpose` emptiness rule has a known cross-implementation divergence** and
  no fixture in any language pins it. This implementation matches the JAVA behaviour: a
  whitespace-padded `"{ }"` is treated as empty and omitted, where the Go reference passes
  it through as `{}`, and the Python reference omits non-dict values that Go and Java
  include. See `DeclaredPurposeWhitespaceDivergence` — a deliberately skipped test that
  names the disagreement rather than hiding it in a comment.
- **The ES6 number serializer is unexercised by the fixtures.** Every JSON number in the
  v1.1 TBS is an integer, because trustScore is deliberately a string. The serializer is
  reachable only through `declaredPurpose`.
