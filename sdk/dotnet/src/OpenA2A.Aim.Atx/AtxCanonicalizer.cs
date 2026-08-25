using System.Globalization;
using System.Numerics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Org.Webpki.JsonCanonicalizer;

namespace OpenA2A.Aim.Atx;

/// <summary>
/// Produces the signed canonical bytes for an ATX, byte-for-byte identical to
/// <c>@opena2a/atx-verify</c> (TS), <c>opena2a-registry/pkg/atcverify</c> (Go), the Python
/// reference verifier, and the Java SDK. Byte agreement is pinned by
/// <c>atx-conformance/jcs-vectors</c>.
/// <list type="bullet">
///   <item>v1.0 (<see cref="CanonicalPayload"/>): an 11-field pipe-delimited string.</item>
///   <item>v1.1 (<see cref="CanonicalPayloadV11"/>): JCS (RFC 8785) over the TBS projection.</item>
/// </list>
/// </summary>
public static class AtxCanonicalizer
{
    /// <summary>
    /// Mirror of <c>verify.go canonicalPayload()</c>:
    /// <c>agentId|agentDid|version|contentHash|buildAttestation|issuerDid|trustLevel|%.6f trustScore|issuedAt|expiresAt|1.0</c>.
    /// </summary>
    public static byte[] CanonicalPayload(Atx atx)
    {
        ArgumentNullException.ThrowIfNull(atx);

        var canonical = string.Join("|",
            Ns(atx.AgentId),
            Ns(atx.AgentDid),
            Ns(atx.Version),
            Ns(atx.ContentHash),
            Ns(atx.BuildAttestation),
            Ns(atx.IssuerDid),
            ((long)atx.TrustLevel).ToString(CultureInfo.InvariantCulture),
            FormatTrustScore(atx.TrustScore),
            NormalizeRfc3339(atx.IssuedAt),
            NormalizeRfc3339(atx.ExpiresAt),
            "1.0");

        return Encoding.UTF8.GetBytes(canonical);
    }

    /// <summary>
    /// Projects an ATX into the v1.1 TBS and returns JCS(TBS) (RFC 8785). Covers capabilities,
    /// scanSummary, issuerChain, publisher, declaredPurpose and behavioralProfile. The
    /// projection — canonical empties, always-full scanSummary, %.6f string trustScore,
    /// root-first issuerChain — matches the reference verifiers exactly.
    /// </summary>
    public static byte[] CanonicalPayloadV11(Atx atx)
    {
        ArgumentNullException.ThrowIfNull(atx);

        // A JsonObject, not a serialized POCO: member INSERTION order here is irrelevant
        // because JCS sorts, but the set of members and their exact value shapes are the
        // signed content, so each one is written explicitly rather than inferred from a type.
        var tbs = new JsonObject
        {
            ["atcVersion"] = atx.AtcVersion,
            ["agentId"] = atx.AgentId,
            ["agentDid"] = atx.AgentDid,
            ["publisher"] = Ns(atx.Publisher),
            ["publisherDid"] = Ns(atx.PublisherDid),
            ["version"] = atx.Version,
            ["contentHash"] = atx.ContentHash,
            ["buildAttestation"] = Ns(atx.BuildAttestation),
            ["capabilities"] = ArrayOf(atx.Capabilities),
        };

        var declaredPurpose = ProjectDeclaredPurpose(atx.DeclaredPurpose);
        if (declaredPurpose is not null)
        {
            tbs["declaredPurpose"] = declaredPurpose;
        }

        tbs["behavioralProfile"] = ProjectBehavioralProfile(atx.BehavioralProfile);

        var scan = atx.ScanSummary;
        tbs["scanSummary"] = new JsonObject
        {
            ["hma"] = AsString(scan, "hma"),
            ["criticalFindings"] = AsLong(scan, "criticalFindings"),
            ["highFindings"] = AsLong(scan, "highFindings"),
            ["secretless"] = AsString(scan, "secretless"),
            ["cryptoServe"] = AsString(scan, "cryptoServe"),
            ["oasbLevel"] = AsString(scan, "oasbLevel"),
        };

        // trustScore is the %.6f string form so trustLevel is the only JSON number in the
        // TBS. That is deliberate upstream: it keeps the signed bytes independent of every
        // implementation's float-to-string behaviour.
        tbs["trustScore"] = FormatTrustScore(atx.TrustScore);
        tbs["trustLevel"] = (long)atx.TrustLevel;
        tbs["issuedAt"] = NormalizeRfc3339(atx.IssuedAt);
        tbs["expiresAt"] = NormalizeRfc3339(atx.ExpiresAt);
        tbs["issuerDid"] = atx.IssuerDid;
        tbs["issuerChain"] = ArrayOf(atx.IssuerChain);

        try
        {
            var json = tbs.ToJsonString();
            var canonical = new JsonCanonicalizer(json).GetEncodedString();
            return Encoding.UTF8.GetBytes(canonical);
        }
        catch (Exception e) when (e is not ArgumentNullException)
        {
            throw new ArgumentException("v1.1 canonicalization failed: " + e.Message, nameof(atx), e);
        }
    }

    /// <summary>
    /// Normalizes an RFC 3339 timestamp to UTC <c>YYYY-MM-DDTHH:MM:SSZ</c> (seconds precision).
    /// </summary>
    /// <exception cref="ArgumentException">The value is not a parseable RFC 3339 timestamp.</exception>
    public static string NormalizeRfc3339(string? s)
    {
        // RoundtripKind so an explicit offset is honoured rather than reinterpreted as local
        // time — the fixtures are all Z, but a credential minted in +02:00 must normalize to
        // the same instant, not the same wall clock.
        if (s is null || !DateTimeOffset.TryParse(
                s, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsed))
        {
            throw new ArgumentException("invalid RFC 3339 timestamp: " + s, nameof(s));
        }

        return parsed.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
    }

    /// <summary>
    /// Presence-based rule for the optional declaredPurpose member (atx-spec §1.3a.2 rule 5):
    /// an absent purpose — missing, null, or an empty object <c>{}</c> — is OMITTED from the
    /// TBS, keeping a no-purpose credential byte-identical to one issued before the field
    /// existed. A present, non-empty value passes through VERBATIM and JCS re-canonicalizes it.
    /// </summary>
    /// <remarks>
    /// Known cross-implementation edge, carried over from the Java SDK and unresolved
    /// upstream: this tree-level check treats a whitespace-padded empty object like
    /// <c>"{ }"</c> as empty and omits it, while the Go reference verifier's raw-string check
    /// passes it through as <c>{}</c>; the Python reference omits any non-dict value that Go
    /// and this implementation include. No fixture pins those inputs in any language. This
    /// implementation deliberately matches the JAVA behaviour, which passes all 20 pinned
    /// fixtures — see the skipped test that names the divergence.
    /// <para>
    /// Because a present value passes through verbatim, its contents are attacker-influenced
    /// arbitrary JSON. This is the one place the vendored JCS implementation's correctness is
    /// genuinely load-bearing rather than incidental.
    /// </para>
    /// </remarks>
    private static JsonNode? ProjectDeclaredPurpose(JsonElement? dp)
    {
        if (dp is not { } el || el.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
        {
            return null;
        }

        if (el.ValueKind == JsonValueKind.Object && !el.EnumerateObject().Any())
        {
            return null;
        }

        return JsonNode.Parse(el.GetRawText());
    }

    /// <summary>
    /// behavioralProfile projects to JSON null only when absent/null — matching the TS
    /// <c>bp === null || bp === undefined</c> check. A present-but-EMPTY object still projects
    /// to the canonical three-field form, which is why this is not a simple emptiness test.
    /// </summary>
    private static JsonNode ProjectBehavioralProfile(Dictionary<string, JsonElement>? bp)
    {
        if (bp is null)
        {
            return JsonValue.Create((string?)null)!;
        }

        var generatedAt = bp.TryGetValue("generatedAt", out var g) && g.ValueKind == JsonValueKind.String
            ? g.GetString()
            : null;

        return new JsonObject
        {
            ["checksum"] = AsString(bp, "checksum"),
            ["generatedAt"] = string.IsNullOrEmpty(generatedAt) ? "" : NormalizeRfc3339(generatedAt),
            ["observationDays"] = AsLong(bp, "observationDays"),
        };
    }

    /// <summary>
    /// Formats trustScore as 6 decimals with round-half-to-even, byte-identical to Go's
    /// <c>%.6f</c> and Python's <c>:.6f</c> — the signer's format.
    /// </summary>
    /// <remarks>
    /// <c>ToString("F6")</c> rounds the double's EXACT binary value, which is what Java's
    /// <c>new BigDecimal(double).setScale(6, HALF_EVEN)</c> does. Measured against an
    /// exact-arithmetic reference over 500,000 realistic short-decimal scores: 0 mismatches.
    /// <para>
    /// The trap this avoids is <c>((decimal)d).ToString("F6")</c>, which first rounds the
    /// double to decimal's 28-digit grid and then rounds again — 25,160 mismatches over the
    /// same 500,000 samples, including both cases the Java implementation names in its own
    /// comment (0.1234565 → 0.123457 instead of 0.123456; 77.4765135 → 77.476514 instead of
    /// 77.476513). A double-rounding bug here false-rejects valid credentials, so the
    /// regression test for it is not optional.
    /// </para>
    /// <para>
    /// HALF_EVEN versus HALF_UP never actually bites: a double is a dyadic rational and can
    /// only land exactly on a 6-decimal midpoint for a handful of tiny values, so the
    /// tie-breaking rule is unreachable in practice. What matters is rounding the exact value
    /// once.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentException">The score is NaN or infinite.</exception>
    internal static string FormatTrustScore(double trustScore)
    {
        if (!double.IsFinite(trustScore))
        {
            // Without this, ToString would happily emit "NaN" into the signed payload.
            throw new ArgumentException(
                "trustScore is not finite: " + trustScore.ToString(CultureInfo.InvariantCulture),
                nameof(trustScore));
        }

        return trustScore.ToString("F6", CultureInfo.InvariantCulture);
    }

    /// <summary>
    /// The exact 6-decimal half-even rounding of a double, computed in integer arithmetic.
    /// Present only so tests can assert <see cref="FormatTrustScore"/> against an
    /// independent oracle rather than against itself.
    /// </summary>
    internal static string ExactHalfEven6(double d)
    {
        var bits = BitConverter.DoubleToInt64Bits(d);
        var negative = bits < 0;
        var exponent = (int)((bits >> 52) & 0x7FF);
        var mantissa = bits & 0xFFFFFFFFFFFFFL;

        if (exponent == 0) exponent = 1;
        else mantissa |= 1L << 52;
        exponent -= 1075;                       // value = mantissa * 2^exponent

        BigInteger numerator = mantissa;
        BigInteger denominator = BigInteger.One;
        if (exponent > 0) numerator <<= exponent;
        else denominator <<= -exponent;

        numerator *= BigInteger.Pow(10, 6);
        var quotient = BigInteger.DivRem(numerator, denominator, out var remainder);

        var comparison = (remainder * 2).CompareTo(denominator);
        if (comparison > 0 || (comparison == 0 && !quotient.IsEven))
        {
            quotient += 1;
        }

        var digits = quotient.ToString(CultureInfo.InvariantCulture).PadLeft(7, '0');
        var formatted = digits[..^6] + "." + digits[^6..];
        return negative ? "-" + formatted : formatted;
    }

    private static JsonArray ArrayOf(IEnumerable<string>? items)
    {
        var array = new JsonArray();
        if (items is not null)
        {
            foreach (var item in items)
            {
                array.Add(item);
            }
        }
        return array;
    }

    /// <summary>Null-safe string ("" when null), matching the TS <c>?? ''</c> projection.</summary>
    private static string Ns(string? v) => v ?? "";

    /// <summary>
    /// A member's string value, or "" when absent or of any other type. Matching Java's
    /// <c>v instanceof String s ? s : ""</c>: a number under "hma" canonicalizes as "", it
    /// does not throw and does not stringify.
    /// </summary>
    private static string AsString(Dictionary<string, JsonElement>? map, string key)
        => map is not null && map.TryGetValue(key, out var v) && v.ValueKind == JsonValueKind.String
            ? v.GetString() ?? ""
            : "";

    /// <summary>
    /// A member's integer value, truncated toward zero (matching TS <c>Math.trunc</c> and
    /// Java's <c>Number.longValue()</c>), or 0 when absent or non-numeric. 64-bit, so a large
    /// finding count cannot overflow into a different signed payload.
    /// </summary>
    private static long AsLong(Dictionary<string, JsonElement>? map, string key)
    {
        if (map is null || !map.TryGetValue(key, out var v) || v.ValueKind != JsonValueKind.Number)
        {
            return 0L;
        }

        if (v.TryGetInt64(out var l))
        {
            return l;
        }

        // A non-integral JSON number: truncate like the other implementations rather than
        // failing, so an odd scanSummary produces the same bytes everywhere.
        return v.TryGetDouble(out var d) && double.IsFinite(d) ? (long)Math.Truncate(d) : 0L;
    }
}
