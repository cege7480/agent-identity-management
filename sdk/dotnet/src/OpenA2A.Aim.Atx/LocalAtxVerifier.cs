using System.Globalization;
using System.Text.Json;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace OpenA2A.Aim.Atx;

/// <summary>
/// Local, offline ATX verifier. Cryptographically real (Ed25519) and interoperable with the
/// conformance fixtures; trust anchors are injected. Mirrors <c>@opena2a/atx-verify</c> (TS),
/// <c>pkg/atcverify</c> (Go), the Python reference verifier and the Java SDK, including
/// key-to-issuer binding.
/// </summary>
/// <remarks>
/// Scope: Ed25519 is verified fully. ML-DSA-65 presence is recorded but verification is
/// delegated — matching the TS/Python reference verifiers and the Java SDK. A production
/// deployment wires the post-quantum half and the live trusted-issuer/CRL anchors.
/// </remarks>
public sealed class LocalAtxVerifier
{
    private const string SupportedV10 = "1.0";
    private const string SupportedV11 = "1.1";

    /// <summary>
    /// Credential deserializer. Case-SENSITIVE on purpose: <c>System.Text.Json</c> defaults to
    /// case-insensitive matching, which is exactly the lenient folding
    /// <see cref="AtxStrictParse"/> exists to detect. Leaving the default on would mean a
    /// credential rejected by the pre-scan could still have been silently field-folded here
    /// if the pre-scan were ever bypassed.
    /// </summary>
    private static readonly JsonSerializerOptions CredentialOptions = new()
    {
        PropertyNameCaseInsensitive = false,
        AllowTrailingCommas = false,
        ReadCommentHandling = JsonCommentHandling.Disallow,
        MaxDepth = AtxStrictParse.MaxDepth,
    };

    private readonly AtxTrustAnchors _anchors;

    /// <summary>Creates a verifier bound to a set of trust anchors.</summary>
    public LocalAtxVerifier(AtxTrustAnchors anchors)
        => _anchors = anchors ?? throw new ArgumentNullException(nameof(anchors));

    /// <summary>
    /// Verifies a credential from its raw JSON bytes, applying the strict parse — reject a
    /// duplicate object member at any depth, folded, see <see cref="AtxStrictParse"/> —
    /// before interpreting any field.
    /// </summary>
    /// <remarks>
    /// This is the entry point wire consumers should use. The <see cref="Atx"/>-taking
    /// overload cannot see duplicate members that a lenient deserialization has already
    /// collapsed, so reaching for it with bytes in hand silently drops a security check.
    /// A duplicate or otherwise unparseable credential rejects as
    /// <see cref="RejectCategory.Malformed"/> — the SDK's structural-parse category; the
    /// reference verifiers call it PARSE_ERROR — with a reason naming the duplicate member.
    /// </remarks>
    public AtxVerificationResult Verify(ReadOnlySpan<byte> credentialJson)
    {
        Atx? atx;
        try
        {
            var duplicate = AtxStrictParse.FirstDuplicateMember(credentialJson);
            if (duplicate is not null)
            {
                return AtxVerificationResult.Reject(
                    RejectCategory.Malformed,
                    $"credential contains duplicate member \"{duplicate}\" (strict parse: the ATX "
                    + "credential is a signed body; RFC 8259 §4 duplicate names are parser-divergent)");
            }

            atx = JsonSerializer.Deserialize<Atx>(credentialJson, CredentialOptions);
        }
        catch (JsonException e)
        {
            return AtxVerificationResult.Reject(
                RejectCategory.Malformed, "credential is not valid ATX JSON: " + e.Message);
        }

        // A bare JSON `null` deserializes to a null Atx. That is not a credential; reject
        // rather than throw a NullReferenceException out of Verify(Atx).
        if (atx is null)
        {
            return AtxVerificationResult.Reject(
                RejectCategory.Malformed, "credential is not valid ATX JSON: document is JSON null");
        }

        return Verify(atx);
    }

    /// <summary>Verifies a credential from its raw JSON string. See <see cref="Verify(ReadOnlySpan{byte})"/>.</summary>
    public AtxVerificationResult Verify(string? credentialJson)
    {
        if (credentialJson is null)
        {
            return AtxVerificationResult.Reject(RejectCategory.Malformed, "credential is null");
        }

        return Verify(System.Text.Encoding.UTF8.GetBytes(credentialJson).AsSpan());
    }

    /// <summary>
    /// Verifies an already-parsed credential.
    /// </summary>
    /// <remarks>
    /// Prefer <see cref="Verify(ReadOnlySpan{byte})"/> when the raw bytes are available: this
    /// overload cannot run the strict parse, because by the time an <see cref="Atx"/> exists
    /// any duplicate members have already been collapsed by whatever produced it.
    /// </remarks>
    public AtxVerificationResult Verify(Atx atx)
    {
        ArgumentNullException.ThrowIfNull(atx);

        var now = (_anchors.TimeProvider ?? TimeProvider.System).GetUtcNow();

        // Step 1: schema version.
        if (atx.AtcVersion is not (SupportedV10 or SupportedV11))
        {
            return AtxVerificationResult.Reject(
                RejectCategory.UnsupportedVersion, "unsupported atxVersion " + atx.AtcVersion);
        }
        var isV11 = atx.AtcVersion == SupportedV11;

        // Step 2: expiry.
        if (atx.ExpiresAt is null || !DateTimeOffset.TryParse(
                atx.ExpiresAt, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var expires))
        {
            return AtxVerificationResult.Reject(RejectCategory.Malformed, "expiresAt is not a valid timestamp");
        }
        if (now > expires)
        {
            return AtxVerificationResult.Reject(
                RejectCategory.Expired, "expired at " + AtxCanonicalizer.NormalizeRfc3339(atx.ExpiresAt));
        }

        // Step 3: revocation (ATX field + federated CRL).
        if (atx.Revoked)
        {
            return AtxVerificationResult.Reject(RejectCategory.Revoked, "credential revoked field is true");
        }

        // A CRL that is present but whose entry list is null is MALFORMED, not empty. Reading
        // it as "nothing is revoked" is a silent fail-open: it is exactly the shape a decoder
        // produces when the feed's JSON carries the list under a different key, so the one
        // case that most needs rejecting looks identical to a clean list. An ABSENT (null) CRL
        // is a different thing — that is the stale-cache path, and the caller's policy has
        // already decided it before reaching here.
        if (_anchors.Crl is { Entries: null })
        {
            return AtxVerificationResult.Reject(
                RejectCategory.Revoked,
                "revocation list is malformed (null entries); refusing to treat as empty");
        }
        if (_anchors.Crl?.Entries is { } entries)
        {
            foreach (var entry in entries)
            {
                if (entry.AgentId is not null && entry.AgentId == atx.AgentId)
                {
                    return AtxVerificationResult.Reject(
                        RejectCategory.Revoked, "agent appears on CRL: " + (entry.Reason ?? ""));
                }
            }
        }

        // Step 4: issuer trust.
        if (_anchors.TrustedIssuers is null
            || atx.IssuerDid is null
            || !_anchors.TrustedIssuers.Contains(atx.IssuerDid))
        {
            return AtxVerificationResult.Reject(
                RejectCategory.UntrustedIssuer, "issuer DID " + atx.IssuerDid + " is not trusted");
        }

        // Step 5: signature verification (Ed25519 fully; ML-DSA-65 presence recorded).
        byte[] payload;
        try
        {
            payload = isV11
                ? AtxCanonicalizer.CanonicalPayloadV11(atx)
                : AtxCanonicalizer.CanonicalPayload(atx);
        }
        catch (Exception e)
        {
            return AtxVerificationResult.Reject(
                RejectCategory.Malformed,
                (isV11 ? "v1.1 canonicalization failed: " : "canonicalization failed: ") + e.Message);
        }

        // Key-to-issuer binding: a key may verify a signature for this credential only if its
        // keyId's controller DID is one of the credential's authorities.
        var authorities = AuthoritySetFor(atx, isV11);
        var edKeys = new List<Ed25519PublicKeyParameters>();
        if (_anchors.PublicKeys is not null)
        {
            foreach (var key in _anchors.PublicKeys)
            {
                if (key.Algorithm != "Ed25519" || !KeyEligible(key.KeyId, authorities))
                {
                    continue;
                }

                var parameters = Ed25519FromRawHex(key.PublicKeyHex);
                if (parameters is not null)
                {
                    edKeys.Add(parameters);
                }
            }
        }

        var edVerified = false;
        var mldsaPresent = false;

        if (atx.Signatures is not null)
        {
            foreach (var signature in atx.Signatures)
            {
                switch (signature.Algorithm)
                {
                    case "Ed25519":
                        byte[] signatureBytes;
                        try
                        {
                            signatureBytes = Convert.FromBase64String(signature.Value ?? "");
                        }
                        catch (FormatException)
                        {
                            return AtxVerificationResult.Reject(
                                RejectCategory.SignatureInvalid,
                                $"signature {signature.KeyId ?? ""} has invalid base64");
                        }

                        if (!edKeys.Any(k => Ed25519Verify(k, payload, signatureBytes)))
                        {
                            return AtxVerificationResult.Reject(
                                RejectCategory.SignatureInvalid,
                                $"Ed25519 signature {signature.KeyId ?? ""} did not verify");
                        }
                        edVerified = true;
                        break;

                    case "ML-DSA-65":
                        // Presence recorded; PQC verification delegated. Not silently skipped.
                        mldsaPresent = true;
                        break;

                    default:
                        // ATX defines only Ed25519 and ML-DSA-65. Reject rather than ignore, to
                        // block typo and Unicode-lookalike bypasses of this switch — an ignored
                        // unknown algorithm is a signature that never had to verify. Matches the
                        // Go reference and conformance verifiers.
                        return AtxVerificationResult.Reject(
                            RejectCategory.SignatureInvalid,
                            "unsupported signature algorithm: " + signature.Algorithm);
                }
            }
        }

        if (!edVerified)
        {
            return AtxVerificationResult.Reject(
                RejectCategory.SignatureInvalid, "no Ed25519 signature verified");
        }

        var oasbLevel =
            atx.ScanSummary is not null
            && atx.ScanSummary.TryGetValue("oasbLevel", out var level)
            && level.ValueKind == JsonValueKind.String
                ? level.GetString()
                : null;

        var context = new ResolutionContext(
            atx.AgentId,
            atx.AgentDid,
            atx.IssuerDid,
            atx.IssuerChain ?? (atx.IssuerDid is null ? [] : [atx.IssuerDid]),
            atx.TrustLevel,
            atx.TrustScore,
            atx.Capabilities ?? [],
            oasbLevel,
            atx.Jurisdiction,
            isV11);

        return AtxVerificationResult.Accept(context, mldsaPresent);
    }

    /// <summary>
    /// DIDs whose keys may sign this credential: the issuer always, plus the issuerChain
    /// authorities for v1.1, where issuerChain is covered by the signature. A v1.0 issuerChain
    /// is UNSIGNED and therefore forgeable by the holder, so it is not trusted as a signer
    /// source — only the issuer is.
    /// </summary>
    private static HashSet<string> AuthoritySetFor(Atx atx, bool isV11)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        if (atx.IssuerDid is not null)
        {
            set.Add(atx.IssuerDid);
        }
        if (isV11 && atx.IssuerChain is not null)
        {
            foreach (var did in atx.IssuerChain)
            {
                set.Add(did);
            }
        }
        return set;
    }

    /// <summary>
    /// Whether a key may verify a signature for an issuer in <paramref name="authorities"/>.
    /// Binding applies only to keys whose keyId is a DID-URL (contains '#'): such a key is
    /// eligible only if its controller is in the set. A key with no '#' fragment is unbound —
    /// legacy single-issuer configs — and stays eligible.
    /// </summary>
    private static bool KeyEligible(string? keyId, HashSet<string> authorities)
    {
        var hash = keyId?.IndexOf('#', StringComparison.Ordinal) ?? -1;
        return hash < 0 || authorities.Contains(keyId![..hash]);
    }

    /// <summary>
    /// Builds Ed25519 parameters from a raw 32-byte public key in hex, or null when the hex is
    /// unusable. Null rather than throwing, because an anchor set may legitimately carry a key
    /// this verifier cannot use, and one bad key should not fail every verification.
    /// </summary>
    /// <remarks>
    /// The Java SDK hand-assembles an X.509 SubjectPublicKeyInfo by prefixing the raw key with
    /// <c>302a300506032b6570032100</c> because the JDK's KeyFactory only accepts SPKI. Bouncy
    /// Castle takes the raw 32 bytes directly, so that prefix has no counterpart here.
    /// </remarks>
    private static Ed25519PublicKeyParameters? Ed25519FromRawHex(string? hex)
    {
        if (hex is null || hex.Length != 64)
        {
            return null;
        }

        Span<byte> raw = stackalloc byte[32];
        if (!TryParseHex(hex, raw))
        {
            return null;
        }

        try
        {
            return new Ed25519PublicKeyParameters(raw.ToArray(), 0);
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static bool TryParseHex(string hex, Span<byte> destination)
    {
        for (var i = 0; i < destination.Length; i++)
        {
            var hi = FromHexDigit(hex[i * 2]);
            var lo = FromHexDigit(hex[(i * 2) + 1]);
            if (hi < 0 || lo < 0)
            {
                return false;
            }
            destination[i] = (byte)((hi << 4) | lo);
        }
        return true;
    }

    private static int FromHexDigit(char c) => c switch
    {
        >= '0' and <= '9' => c - '0',
        >= 'a' and <= 'f' => c - 'a' + 10,
        >= 'A' and <= 'F' => c - 'A' + 10,
        _ => -1,
    };

    private static bool Ed25519Verify(
        Ed25519PublicKeyParameters key, byte[] payload, byte[] signature)
    {
        // Ed25519 signatures are exactly 64 bytes. BouncyCastle's VerifySignature throws on a
        // wrong length rather than returning false, and a malformed signature must be a
        // rejection, not an exception escaping the verifier.
        if (signature.Length != 64)
        {
            return false;
        }

        try
        {
            var signer = new Ed25519Signer();
            signer.Init(false, key);
            signer.BlockUpdate(payload, 0, payload.Length);
            return signer.VerifySignature(signature);
        }
        catch (Exception)
        {
            return false;
        }
    }
}
