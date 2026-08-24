using System.Text;
using System.Text.Json;
using Xunit;

namespace OpenA2A.Aim.Atx.Tests;

/// <summary>
/// Conformance gate: run <see cref="LocalAtxVerifier"/> against the OpenA2A ATX conformance
/// fixtures — verbatim copies of atx-conformance/fixtures, byte-identical to the Java SDK's
/// copy, including their pinned Ed25519 signatures and issuer public keys. Proves this
/// verifier accepts and rejects exactly the credentials the Go, Python, TypeScript and Java
/// verifiers do.
/// </summary>
/// <remarks>
/// We assert the machine contract (verifyResult + rejectCategory), NOT the fixtures'
/// reasonContains — that is the reference verifiers' own wording, and pinning prose would
/// make a reworded error a test failure. Where the reference verifiers report PARSE_ERROR
/// (strict-parse rejections), this SDK reports <see cref="RejectCategory.Malformed"/>,
/// matching the Java SDK and <c>@opena2a/atx-verify</c>, whose shared RejectCategory union has
/// no PARSE_ERROR member.
/// </remarks>
public class ConformanceTests
{
    // The expected verdicts are transcribed from LocalAtxVerifierConformanceTest.java:43-66.
    // Kept in the same order so the two lists can be diffed by eye.
    public static TheoryData<string, string, string?> Fixtures() => new()
    {
        { "baseline-valid.json",                       "ACCEPT", null },
        { "baseline-valid-hybrid.json",                "ACCEPT", null },
        { "threshold-2of3-cosignature.json",           "ACCEPT", null },
        { "tampered-signature.json",                   "REJECT", "SignatureInvalid" },
        { "expired.json",                              "REJECT", "Expired" },
        { "revoked.json",                              "REJECT", "Revoked" },
        { "wrong-issuer.json",                         "REJECT", "UntrustedIssuer" },
        { "malformed-schema.json",                     "REJECT", "UnsupportedVersion" },
        { "cross-issuer-key.json",                     "REJECT", "SignatureInvalid" },
        { "v1_1-baseline-valid.json",                  "ACCEPT", null },
        { "v1_1-baseline-valid-hybrid.json",           "ACCEPT", null },
        { "v1_1-declared-purpose-valid.json",          "ACCEPT", null },
        { "v1_1-tampered-capabilities.json",           "REJECT", "SignatureInvalid" },
        { "v1_1-tampered-declared-purpose.json",       "REJECT", "SignatureInvalid" },
        { "v1_1-cross-issuer-key.json",                "REJECT", "SignatureInvalid" },
        { "v1_1-declared-purpose-empty-whitespace.json", "ACCEPT", null },
        { "v1_1-declared-purpose-array-injected.json",  "REJECT", "SignatureInvalid" },
        { "v1_1-declared-purpose-string-injected.json", "REJECT", "SignatureInvalid" },
        // Strict-parse rejections. The suite pins these PARSE_ERROR; this SDK has no such
        // category and reports Malformed — see the class remarks.
        { "v1_1-duplicate-purpose-member.json",        "REJECT", "Malformed" },
        { "v1_1-case-variant-member.json",             "REJECT", "Malformed" },
    };

    [Theory]
    [MemberData(nameof(Fixtures))]
    public void Fixture(string file, string expectedResult, string? expectedRejectCategory)
    {
        var fixtureBytes = File.ReadAllBytes(Path.Combine("atx-fixtures", file));
        using var document = JsonDocument.Parse(fixtureBytes);
        var verifierState = document.RootElement.GetProperty("verifierState");

        // Verify from the RAW credential bytes so the strict parse — duplicate and
        // fold-colliding members at any depth — runs before any field is interpreted. The
        // Atx-taking overload cannot see members a lenient deserialization has already
        // collapsed. The fixture wrapper itself stays lenient; only the atx credential is
        // strict-parsed.
        var atxBytes = RawAtxBytes(fixtureBytes);
        var result = new LocalAtxVerifier(AnchorsFrom(verifierState)).Verify(atxBytes);

        if (expectedResult == "ACCEPT")
        {
            Assert.True(result.Valid, $"expected ACCEPT, got: {result.Reason}");
        }
        else
        {
            Assert.False(result.Valid, "expected REJECT but verifier accepted");
            if (expectedRejectCategory is not null)
            {
                Assert.Equal(
                    Enum.Parse<RejectCategory>(expectedRejectCategory),
                    result.RejectCategory);
            }
        }
    }

    /// <summary>
    /// Every accepted fixture must also report whether it carried a post-quantum signature.
    /// The two "hybrid" fixtures do; the plain baselines do not. Without this, an
    /// implementation that dropped ML-DSA handling entirely would still pass the gate above,
    /// because presence is not what decides accept or reject.
    /// </summary>
    [Theory]
    [InlineData("baseline-valid.json", false)]
    [InlineData("baseline-valid-hybrid.json", true)]
    [InlineData("v1_1-baseline-valid.json", false)]
    [InlineData("v1_1-baseline-valid-hybrid.json", true)]
    public void RecordsMldsaPresence(string file, bool expected)
    {
        var fixtureBytes = File.ReadAllBytes(Path.Combine("atx-fixtures", file));
        using var document = JsonDocument.Parse(fixtureBytes);

        var result = new LocalAtxVerifier(AnchorsFrom(document.RootElement.GetProperty("verifierState")))
            .Verify(RawAtxBytes(fixtureBytes));

        Assert.True(result.Valid, result.Reason);
        Assert.Equal(expected, result.MldsaPresent);
    }

    /// <summary>
    /// v1.0 credentials must report SignedCapabilities=false and v1.1 true. This is the flag
    /// an authorization decision keys on: treating a v1.0 credential's capabilities as signed
    /// trusts a list the holder can forge.
    /// </summary>
    [Theory]
    [InlineData("baseline-valid.json", false)]
    [InlineData("v1_1-baseline-valid.json", true)]
    public void SignedCapabilitiesTracksVersion(string file, bool expected)
    {
        var fixtureBytes = File.ReadAllBytes(Path.Combine("atx-fixtures", file));
        using var document = JsonDocument.Parse(fixtureBytes);

        var result = new LocalAtxVerifier(AnchorsFrom(document.RootElement.GetProperty("verifierState")))
            .Verify(RawAtxBytes(fixtureBytes));

        Assert.True(result.Valid, result.Reason);
        Assert.NotNull(result.Context);
        Assert.Equal(expected, result.Context!.SignedCapabilities);
    }

    /// <summary>
    /// The raw-bytes entry point must reject every non-credential document as Malformed and
    /// never throw. Covers the JSON literal null, bare scalars, a top-level array, and
    /// empty/whitespace input.
    /// </summary>
    [Theory]
    [InlineData("null")]
    [InlineData("5")]
    [InlineData("\"x\"")]
    [InlineData("true")]
    [InlineData("[]")]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("{")]
    [InlineData("{\"atcVersion\":}")]
    public void DegenerateCredentialsRejectMalformed(string bad)
    {
        var verifier = new LocalAtxVerifier(new AtxTrustAnchors([], [], null, TimeProvider.System));

        var result = verifier.Verify(bad);

        Assert.False(result.Valid, $"expected reject for: [{bad}]");
        Assert.Equal(RejectCategory.Malformed, result.RejectCategory);
    }

    [Fact]
    public void NullCredentialRejectsMalformed()
    {
        var verifier = new LocalAtxVerifier(new AtxTrustAnchors([], [], null, TimeProvider.System));

        Assert.Equal(RejectCategory.Malformed, verifier.Verify((string?)null).RejectCategory);
    }

    private static AtxTrustAnchors AnchorsFrom(JsonElement verifierState)
    {
        var clock = new FixedTimeProvider(
            DateTimeOffset.Parse(verifierState.GetProperty("clockRfc3339").GetString()!));

        var trustedIssuers = verifierState.GetProperty("trustedIssuers")
            .EnumerateArray().Select(n => n.GetString()!).ToList();

        var publicKeys = verifierState.GetProperty("publicKeys")
            .EnumerateArray()
            .Select(k => new AtxPublicKey(
                k.GetProperty("algorithm").GetString()!,
                k.GetProperty("publicKeyHex").GetString()!,
                k.TryGetProperty("keyId", out var keyId) && keyId.ValueKind == JsonValueKind.String
                    ? keyId.GetString()
                    : null))
            .ToList();

        Crl? crl = null;
        if (verifierState.TryGetProperty("crl", out var crlNode)
            && crlNode.TryGetProperty("entries", out var entriesNode)
            && entriesNode.ValueKind == JsonValueKind.Array)
        {
            crl = new Crl(entriesNode.EnumerateArray()
                .Select(e => new CrlEntry(
                    e.GetProperty("agentId").GetString(),
                    e.TryGetProperty("reason", out var r) && r.ValueKind == JsonValueKind.String
                        ? r.GetString()
                        : null))
                .ToList());
        }

        return new AtxTrustAnchors(trustedIssuers, publicKeys, crl, clock);
    }

    /// <summary>
    /// Extracts the VERBATIM bytes of the fixture's <c>atx</c> credential value, preserving
    /// duplicate and case-variant members that a tree parse would collapse. Uses the streaming
    /// reader's byte offsets: the slice runs from the credential's opening brace to just past
    /// its matching close.
    /// </summary>
    internal static byte[] RawAtxBytes(byte[] fixtureBytes)
    {
        var reader = new Utf8JsonReader(fixtureBytes, new JsonReaderOptions { MaxDepth = 256 });

        if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
        {
            throw new InvalidOperationException("fixture is not a JSON object");
        }

        while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
        {
            var isAtx = reader.TokenType == JsonTokenType.PropertyName
                        && reader.ValueTextEquals("atx");

            reader.Read(); // move to the value

            if (isAtx)
            {
                var start = (int)reader.TokenStartIndex;
                reader.Skip();
                var end = (int)reader.BytesConsumed;
                return fixtureBytes[start..end];
            }

            if (reader.TokenType is JsonTokenType.StartObject or JsonTokenType.StartArray)
            {
                reader.Skip();
            }
        }

        throw new InvalidOperationException("fixture has no atx member");
    }

    /// <summary>
    /// A TimeProvider pinned to a fixture's clockRfc3339. Every expiry fixture depends on the
    /// verifier seeing a specific instant, so the clock is injected rather than mocked.
    /// </summary>
    private sealed class FixedTimeProvider(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }
}
