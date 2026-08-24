using System.Globalization;
using System.Text.Json;
using Xunit;

namespace OpenA2A.Aim.Atx.Tests;

/// <summary>
/// Byte-agreement gate: the .NET canonicalizer must reproduce the exact bytes the
/// TS/Go/Python/Java verifiers produce. If the JCS implementation or the TBS projection is
/// off by a single byte, these fail — proving interop before any signature is checked.
/// </summary>
public class CanonicalizerTests
{
    /// <summary>
    /// Pinned in atx-conformance/jcs-vectors/vectors/01-baseline.json; transcribed verbatim
    /// from the Java SDK's AtxCanonicalizerTest.V11_BASELINE_CANONICAL_HEX, which took it from
    /// @opena2a/atx-verify src/atx.test.ts.
    /// </summary>
    private const string V11BaselineCanonicalHex =
        "7b226167656e74446964223a226469643a6f70656e6132613a6167656e743a6167656e745f636f6e666f726d616e63655f746573745f303031222c226167656e744964223a226167656e745f636f6e666f726d616e63655f746573745f303031222c2261746356657273696f6e223a22312e31222c226265686176696f72616c50726f66696c65223a7b22636865636b73756d223a227368613235363a676869373839222c2267656e6572617465644174223a22323032362d30352d31395430303a30303a30305a222c226f62736572766174696f6e44617973223a31347d2c226275696c644174746573746174696f6e223a2268747470733a2f2f736c73612e6465762f70726f76656e616e63652f7631236f70656e6132612d636f6e666f726d616e6365222c226361706162696c6974696573223a5b22726561643a7075626c6963222c2277726974653a6f776e6564225d2c22636f6e74656e7448617368223a2230303030313131313232323233333333343434343535353536363636373737373838383839393939616161616262626263636363646464646565656566666666222c22657870697265734174223a22323039392d31322d33315432333a35393a35395a222c226973737565644174223a22323032362d30352d32335430303a30303a30305a222c22697373756572436861696e223a5b226469643a6f70656e6132613a617574686f726974793a6f70656e6132612e6f72672d726f6f74222c226469643a6f70656e6132613a617574686f726974793a6f70656e6132612e6f7267225d2c22697373756572446964223a226469643a6f70656e6132613a617574686f726974793a6f70656e6132612e6f7267222c227075626c6973686572223a226f70656e6132612d636f6e666f726d616e6365222c227075626c6973686572446964223a226469643a6f70656e6132613a7075626c69736865723a6f70656e6132612d636f6e666f726d616e6365222c227363616e53756d6d617279223a7b22637269746963616c46696e64696e6773223a302c2263727970746f5365727665223a226e6f2d7765616b2d63727970746f222c226869676846696e64696e6773223a302c22686d61223a22706173736564222c226f6173624c6576656c223a224c31222c227365637265746c657373223a22636c65616e227d2c2274727573744c6576656c223a342c22747275737453636f7265223a2238372e353030303030222c2276657273696f6e223a22312e302e30227d";

    /// <summary>The credential that projects to the jcs-vectors baseline vector.</summary>
    private static Atx V11Baseline() => new()
    {
        AtcVersion = "1.1",
        AgentId = "agent_conformance_test_001",
        AgentDid = "did:opena2a:agent:agent_conformance_test_001",
        Publisher = "opena2a-conformance",
        PublisherDid = "did:opena2a:publisher:opena2a-conformance",
        Version = "1.0.0",
        ContentHash = "0000111122223333444455556666777788889999aaaabbbbccccddddeeeeffff",
        BuildAttestation = "https://slsa.dev/provenance/v1#opena2a-conformance",
        IssuerDid = "did:opena2a:authority:opena2a.org",
        IssuerChain = ["did:opena2a:authority:opena2a.org-root", "did:opena2a:authority:opena2a.org"],
        TrustLevel = 4,
        TrustScore = 87.5,
        IssuedAt = "2026-05-23T00:00:00Z",
        ExpiresAt = "2099-12-31T23:59:59Z",
        Capabilities = ["read:public", "write:owned"],
        BehavioralProfile = Obj("""
            {"checksum":"sha256:ghi789","generatedAt":"2026-05-19T00:00:00Z","observationDays":14}
            """),
        ScanSummary = Obj("""
            {"hma":"passed","criticalFindings":0,"highFindings":0,
             "secretless":"clean","cryptoServe":"no-weak-crypto","oasbLevel":"L1"}
            """),
    };

    [Fact]
    public void ReproducesPinnedV11BaselineCanonicalBytes()
    {
        var hex = Convert.ToHexString(AtxCanonicalizer.CanonicalPayloadV11(V11Baseline())).ToLowerInvariant();

        Assert.Equal(V11BaselineCanonicalHex, hex);
    }

    /// <summary>
    /// The v1.0 form is a pipe-delimited string, not JSON, and its field order is positional —
    /// so an accidental reordering produces a valid-looking payload that verifies against
    /// nothing.
    /// </summary>
    [Fact]
    public void V10CanonicalPayloadIsThePipeForm()
    {
        var payload = System.Text.Encoding.UTF8.GetString(AtxCanonicalizer.CanonicalPayload(V11Baseline()));

        Assert.Equal(
            "agent_conformance_test_001|did:opena2a:agent:agent_conformance_test_001|1.0.0|"
            + "0000111122223333444455556666777788889999aaaabbbbccccddddeeeeffff|"
            + "https://slsa.dev/provenance/v1#opena2a-conformance|did:opena2a:authority:opena2a.org|"
            + "4|87.500000|2026-05-23T00:00:00Z|2099-12-31T23:59:59Z|1.0",
            payload);
    }

    /// <summary>
    /// An absent declaredPurpose — missing, null, or an empty object — must be OMITTED, so a
    /// no-purpose credential stays byte-identical to one issued before the field existed.
    /// Emitting <c>"declaredPurpose":null</c> instead would invalidate every pre-existing
    /// signature at once.
    /// </summary>
    [Theory]
    [InlineData(null)]
    [InlineData("null")]
    [InlineData("{}")]
    public void AbsentDeclaredPurposeIsOmitted(string? raw)
    {
        var atx = V11Baseline();
        atx.DeclaredPurpose = raw is null ? null : JsonDocument.Parse(raw).RootElement.Clone();

        var canonical = System.Text.Encoding.UTF8.GetString(AtxCanonicalizer.CanonicalPayloadV11(atx));

        Assert.DoesNotContain("declaredPurpose", canonical, StringComparison.Ordinal);
        Assert.Equal(
            V11BaselineCanonicalHex,
            Convert.ToHexString(AtxCanonicalizer.CanonicalPayloadV11(atx)).ToLowerInvariant());
    }

    /// <summary>
    /// A present, non-empty declaredPurpose passes through verbatim and JCS re-canonicalizes
    /// it — which means JCS sorts its members. This is the one place the vendored JCS
    /// implementation handles attacker-influenced arbitrary JSON.
    /// </summary>
    [Fact]
    public void PresentDeclaredPurposeIsCanonicalizedNotCopied()
    {
        var atx = V11Baseline();
        atx.DeclaredPurpose = JsonDocument.Parse("""{"z":1,"a":{"n":"北京"}}""").RootElement.Clone();

        var canonical = System.Text.Encoding.UTF8.GetString(AtxCanonicalizer.CanonicalPayloadV11(atx));

        // Members sorted by JCS, and non-ASCII emitted raw rather than \u-escaped.
        Assert.Contains("""
            "declaredPurpose":{"a":{"n":"北京"},"z":1}
            """.Trim(), canonical, StringComparison.Ordinal);
    }

    /// <summary>
    /// behavioralProfile projects to JSON null only when ABSENT. A present-but-empty object
    /// still projects to the canonical three-field form — so this is not an emptiness test,
    /// and conflating the two changes the signed bytes.
    /// </summary>
    [Fact]
    public void EmptyBehavioralProfileStillProjectsThreeFields()
    {
        var atx = V11Baseline();
        atx.BehavioralProfile = [];

        var canonical = System.Text.Encoding.UTF8.GetString(AtxCanonicalizer.CanonicalPayloadV11(atx));

        Assert.Contains("""
            "behavioralProfile":{"checksum":"","generatedAt":"","observationDays":0}
            """.Trim(), canonical, StringComparison.Ordinal);
    }

    [Fact]
    public void AbsentBehavioralProfileProjectsNull()
    {
        var atx = V11Baseline();
        atx.BehavioralProfile = null;

        var canonical = System.Text.Encoding.UTF8.GetString(AtxCanonicalizer.CanonicalPayloadV11(atx));

        Assert.Contains("\"behavioralProfile\":null", canonical, StringComparison.Ordinal);
    }

    /// <summary>
    /// scanSummary is always emitted in full, with canonical empties for absent members — so a
    /// credential with no scan produces the same shape as one with a scan, and the signature
    /// covers the absence rather than a missing member.
    /// </summary>
    [Fact]
    public void AbsentScanSummaryProjectsCanonicalEmpties()
    {
        var atx = V11Baseline();
        atx.ScanSummary = null;

        var canonical = System.Text.Encoding.UTF8.GetString(AtxCanonicalizer.CanonicalPayloadV11(atx));

        Assert.Contains("""
            "scanSummary":{"criticalFindings":0,"cryptoServe":"","highFindings":0,"hma":"","oasbLevel":"","secretless":""}
            """.Trim(), canonical, StringComparison.Ordinal);
    }

    /// <summary>
    /// Timestamps normalize to UTC at seconds precision, so an offset-bearing or
    /// sub-second-bearing timestamp canonicalizes identically to its Z form.
    /// </summary>
    [Theory]
    [InlineData("2026-05-23T00:00:00Z", "2026-05-23T00:00:00Z")]
    [InlineData("2026-05-23T02:00:00+02:00", "2026-05-23T00:00:00Z")]
    [InlineData("2026-05-23T00:00:00.123456Z", "2026-05-23T00:00:00Z")]
    [InlineData("2026-05-22T19:00:00-05:00", "2026-05-23T00:00:00Z")]
    public void NormalizeRfc3339(string input, string expected)
        => Assert.Equal(expected, AtxCanonicalizer.NormalizeRfc3339(input));

    [Theory]
    [InlineData("not a date")]
    [InlineData("")]
    [InlineData(null)]
    public void NormalizeRfc3339RejectsGarbage(string? input)
        => Assert.Throws<ArgumentException>(() => AtxCanonicalizer.NormalizeRfc3339(input));

    /// <summary>
    /// A KNOWN cross-implementation divergence, skipped rather than deleted so the
    /// disagreement is visible in test output instead of buried in a comment.
    /// </summary>
    /// <remarks>
    /// For a whitespace-padded empty object, the three implementations disagree:
    /// this one and the Java SDK do a tree-level emptiness check and OMIT it; the Go reference
    /// verifier does a raw-STRING check and passes it through as <c>{}</c>; the Python
    /// reference omits any non-dict value that Go and Java include. No fixture in any language
    /// pins these inputs, so there is nothing to conform to yet — the atx-conformance suite
    /// tracks it. This implementation deliberately matches Java, which passes all 20 pinned
    /// fixtures. Un-skip when a fixture lands and settles it.
    /// </remarks>
    [Fact(Skip = "no pinned fixture in any language; tracked in atx-conformance. "
                 + "This SDK matches the Java behaviour (omit); Go passes it through.")]
    public void DeclaredPurposeWhitespaceDivergence()
    {
        var atx = V11Baseline();
        atx.DeclaredPurpose = JsonDocument.Parse("{ }").RootElement.Clone();

        var canonical = System.Text.Encoding.UTF8.GetString(AtxCanonicalizer.CanonicalPayloadV11(atx));

        // What Go would produce. We currently produce the line below it.
        Assert.Contains("\"declaredPurpose\":{}", canonical, StringComparison.Ordinal);
    }

    private static Dictionary<string, JsonElement> Obj(string json)
        => JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(json)!;
}

/// <summary>
/// The trustScore format is the one place a faithful transliteration of the Java goes wrong,
/// so it gets its own class. Java uses <c>new BigDecimal(double).setScale(6, HALF_EVEN)</c> —
/// the EXACT-binary constructor — precisely because the obvious formatting call rounds
/// differently.
/// </summary>
public class TrustScoreFormatTests
{
    /// <summary>
    /// The two cases the Java implementation names in its own comment. If .NET rounded like
    /// Java's rejected <c>String.format("%.6f")</c>, these would come out one ulp high and
    /// every credential carrying such a score would false-reject.
    /// </summary>
    [Theory]
    [InlineData(0.1234565, "0.123456")]
    [InlineData(77.4765135, "77.476513")]
    [InlineData(87.5, "87.500000")]
    [InlineData(0.0, "0.000000")]
    [InlineData(100.0, "100.000000")]
    public void MatchesJavaExactHalfEven(double score, string expected)
    {
        // Call the PRODUCTION formatter, not ToString("F6") directly. An earlier version of
        // this test asserted against ToString and the oracle only -- it passed identically
        // whether FormatTrustScore used ToString or the broken decimal cast, which made it a
        // test of the oracle rather than of the code. Mutation testing caught that.
        Assert.Equal(expected, AtxCanonicalizer.FormatTrustScore(score));
        Assert.Equal(expected, AtxCanonicalizer.ExactHalfEven6(score));
    }

    /// <summary>
    /// The regression that matters: ((decimal)d).ToString("F6") is the natural-looking C#
    /// translation and it is WRONG, because it rounds twice — first onto decimal's 28-digit
    /// grid, then to 6 places. Over 200,000 realistic short-decimal scores it diverges on
    /// roughly 5%. This test pins the trap open so nobody "simplifies" the formatter into it.
    /// </summary>
    [Fact]
    public void DecimalCastWouldDivergeAndIsNotUsed()
    {
        var random = new Random(20260824);
        var f6Mismatches = 0;
        var decimalMismatches = 0;
        const int samples = 200_000;

        for (var i = 0; i < samples; i++)
        {
            // The shape a NUMERIC(x,7) trust score actually produces.
            var d = Math.Round(random.NextDouble() * 100.0, 7);
            var exact = AtxCanonicalizer.ExactHalfEven6(d);

            if (AtxCanonicalizer.FormatTrustScore(d) != exact) f6Mismatches++;
            if (((decimal)d).ToString("F6", CultureInfo.InvariantCulture) != exact) decimalMismatches++;
        }

        // If FormatTrustScore is ever "simplified" into the decimal cast, this is the
        // assertion that goes red -- it is measured against the production path.
        Assert.Equal(0, f6Mismatches);
        Assert.True(
            decimalMismatches > 0,
            "the decimal cast is supposed to be wrong; if this ever passes, the comparison "
            + "no longer proves the formatter avoids a real trap");
    }

    /// <summary>
    /// A non-finite score must throw rather than write "NaN" into the signed payload.
    /// </summary>
    [Theory]
    [InlineData(double.NaN)]
    [InlineData(double.PositiveInfinity)]
    [InlineData(double.NegativeInfinity)]
    public void NonFiniteScoreThrows(double score)
    {
        var atx = new Atx
        {
            AtcVersion = "1.1",
            TrustScore = score,
            IssuedAt = "2026-05-23T00:00:00Z",
            ExpiresAt = "2099-12-31T23:59:59Z",
        };

        Assert.Throws<ArgumentException>(() => AtxCanonicalizer.CanonicalPayloadV11(atx));
    }
}
