using System.Text.Json;
using System.Text.Json.Serialization;

namespace OpenA2A.Aim.Atx;

/// <summary>
/// Why an ATX credential was rejected. Mirrors the <c>RejectCategory</c> union in
/// <c>@opena2a/atx-verify</c> (TS), the Java SDK's enum of the same name, and the reject
/// reasons in the Go/Python reference verifiers, so the structured outcome is
/// interoperable across SDKs.
/// </summary>
/// <remarks>
/// The reference verifiers additionally report <c>PARSE_ERROR</c> for strict-parse
/// rejections. This union has no such member — matching the Java SDK and
/// <c>@opena2a/atx-verify</c> — and reports <see cref="Malformed"/> instead.
/// </remarks>
public enum RejectCategory
{
    /// <summary>atcVersion is neither "1.0" nor "1.1".</summary>
    UnsupportedVersion,

    /// <summary>The credential's expiresAt is in the past relative to the verifier's clock.</summary>
    Expired,

    /// <summary>The credential is revoked, by its own field or by the CRL.</summary>
    Revoked,

    /// <summary>The issuer DID is not in the configured trust anchors.</summary>
    UntrustedIssuer,

    /// <summary>No Ed25519 signature verified, or an unsupported algorithm was present.</summary>
    SignatureInvalid,

    /// <summary>Structurally unusable: not ATX JSON, a duplicate member, or an unparseable field.</summary>
    Malformed,
}

/// <summary>A signature reference on an ATX credential.</summary>
/// <param name="KeyId">
/// Identifier of the signing key. Informational only: key binding uses the verifier's own
/// configured key ids, never this attacker-supplied one.
/// </param>
/// <param name="Algorithm">"Ed25519" or "ML-DSA-65".</param>
/// <param name="Value">Base64-encoded signature value.</param>
public sealed record AtxSignature(
    [property: JsonPropertyName("keyId")] string? KeyId,
    [property: JsonPropertyName("algorithm")] string? Algorithm,
    [property: JsonPropertyName("value")] string? Value);

/// <summary>A public key the verifier trusts, keyed by algorithm.</summary>
/// <param name="Algorithm">"Ed25519" (verified) or "ML-DSA-65" (presence recorded only).</param>
/// <param name="PublicKeyHex">Hex-encoded raw public key; 32 bytes for Ed25519.</param>
/// <param name="KeyId">
/// Optional DID-URL identifying the key and its controller, e.g.
/// <c>did:opena2a:authority:opena2a.org#key-1</c>. When present (contains '#'), the key is
/// BOUND to its controller DID and may verify only credentials issued by that DID — or, for
/// v1.1, by a signed issuerChain authority. A key with no '#' fragment is unbound and
/// eligible for any issuer, which is the single-issuer back-compatibility path.
/// </param>
public sealed record AtxPublicKey(string Algorithm, string PublicKeyHex, string? KeyId = null);

/// <summary>A cached, federated certificate revocation list.</summary>
/// <param name="Entries">
/// The revoked agents. A <see cref="Crl"/> whose Entries is null is treated as MALFORMED
/// rather than empty — see <see cref="LocalAtxVerifier"/>.
/// </param>
public sealed record Crl(IReadOnlyList<CrlEntry>? Entries);

/// <summary>One revoked agent.</summary>
public sealed record CrlEntry(string? AgentId, string? Reason);

/// <summary>
/// Trust anchors the verifier evaluates against. In production these are fetched once from
/// AIM/the Registry and cached; revocation rides on the short-lived, asynchronously
/// refreshed CRL.
/// </summary>
/// <remarks>
/// SECURITY — a multi-issuer anchor set is safe only when every key carries a DID-URL
/// <see cref="AtxPublicKey.KeyId"/>. An unbound key is eligible for any issuer, so mixing
/// one into a multi-issuer set lets any trusted issuer's key validate any other's
/// credential.
/// </remarks>
/// <param name="TrustedIssuers">Issuer DIDs the verifier trusts.</param>
/// <param name="PublicKeys">Issuer public keys. Ed25519 verified; ML-DSA-65 recorded.</param>
/// <param name="Crl">Cached revocation list, or null when none is configured.</param>
/// <param name="TimeProvider">
/// Clock source. Null means <see cref="System.TimeProvider.System"/>. Injectable because
/// every expiry fixture pins a specific instant.
/// </param>
public sealed record AtxTrustAnchors(
    IReadOnlyList<string>? TrustedIssuers,
    IReadOnlyList<AtxPublicKey>? PublicKeys,
    Crl? Crl = null,
    TimeProvider? TimeProvider = null);

/// <summary>
/// Context derived from a <em>verified</em> ATX. Contains no backend information.
/// </summary>
/// <param name="AgentId">Stable agent identifier from the verified credential.</param>
/// <param name="AgentDid">The agent's DID.</param>
/// <param name="IssuerDid">DID of the issuing authority.</param>
/// <param name="IssuerChain">Root-first chain of authorities; the issuer alone when absent.</param>
/// <param name="TrustLevel">Discrete trust tier.</param>
/// <param name="TrustScore">Continuous trust score.</param>
/// <param name="Capabilities">Capabilities granted; empty when absent.</param>
/// <param name="OasbLevel">scanSummary.oasbLevel when it is a string, else null.</param>
/// <param name="Jurisdiction">Jurisdictions the agent operates under; null when absent.</param>
/// <param name="SignedCapabilities">
/// True when the credential is v1.1+, i.e. capabilities/scanSummary/issuerChain are covered
/// by the signature and may be trusted for authorization. False for v1.0, where those fields
/// are forgeable by the holder — which is the whole reason this flag is on the result rather
/// than left for the caller to infer from a version string.
/// </param>
public sealed record ResolutionContext(
    string? AgentId,
    string? AgentDid,
    string? IssuerDid,
    IReadOnlyList<string> IssuerChain,
    int TrustLevel,
    double TrustScore,
    IReadOnlyList<string> Capabilities,
    string? OasbLevel,
    IReadOnlyList<string>? Jurisdiction,
    bool SignedCapabilities);

/// <summary>
/// Outcome of <see cref="LocalAtxVerifier.Verify(ReadOnlySpan{byte})"/>. On success
/// <see cref="Valid"/> is true and <see cref="Context"/> is present; on failure
/// <see cref="RejectCategory"/> and <see cref="Reason"/> explain why.
/// </summary>
/// <param name="Valid">Whether the credential verified.</param>
/// <param name="Context">Present if and only if <paramref name="Valid"/> is true.</param>
/// <param name="RejectCategory">Present if and only if <paramref name="Valid"/> is false.</param>
/// <param name="Reason">Human-readable reason, in this verifier's own wording.</param>
/// <param name="MldsaPresent">
/// Whether an ML-DSA-65 signature was present. Recorded rather than silently skipped: a
/// caller that requires post-quantum coverage can see that this verifier did not provide it.
/// </param>
public sealed record AtxVerificationResult(
    bool Valid,
    ResolutionContext? Context,
    RejectCategory? RejectCategory,
    string? Reason,
    bool MldsaPresent)
{
    internal static AtxVerificationResult Reject(RejectCategory category, string reason)
        => new(false, null, category, reason, false);

    internal static AtxVerificationResult Accept(ResolutionContext context, bool mldsaPresent)
        => new(true, context, null, null, mldsaPresent);
}

/// <summary>
/// The ATX (Agent Trust eXtension) credential, as parsed for verification. Only the fields
/// the canonicalizer or verifier touch are typed; everything else is tolerated, because the
/// fixtures carry id, transparencyLogIndex, revokedAt, createdAt and more.
/// </summary>
/// <remarks>
/// ATX is the current name for the credential formerly called ATC; the wire field is still
/// <c>atcVersion</c>, dual-supporting "1.0" and "1.1".
/// </remarks>
public sealed class Atx
{
    /// <summary>Schema version: "1.0" or "1.1".</summary>
    [JsonPropertyName("atcVersion")] public string? AtcVersion { get; set; }

    /// <summary>Stable agent identifier.</summary>
    [JsonPropertyName("agentId")] public string? AgentId { get; set; }

    /// <summary>The agent's DID.</summary>
    [JsonPropertyName("agentDid")] public string? AgentDid { get; set; }

    /// <summary>Publisher name.</summary>
    [JsonPropertyName("publisher")] public string? Publisher { get; set; }

    /// <summary>Publisher DID.</summary>
    [JsonPropertyName("publisherDid")] public string? PublisherDid { get; set; }

    /// <summary>Agent version string.</summary>
    [JsonPropertyName("version")] public string? Version { get; set; }

    /// <summary>Hash of the agent content this credential attests to.</summary>
    [JsonPropertyName("contentHash")] public string? ContentHash { get; set; }

    /// <summary>Build provenance reference.</summary>
    [JsonPropertyName("buildAttestation")] public string? BuildAttestation { get; set; }

    /// <summary>Capabilities granted. Signed only in v1.1.</summary>
    [JsonPropertyName("capabilities")] public List<string>? Capabilities { get; set; }

    /// <summary>
    /// Declared purpose (atx-spec §1.5); null when absent. Kept as a raw JSON tree because
    /// the v1.1 TBS passes a present, non-empty object through VERBATIM for JCS to
    /// re-canonicalize (§1.3a.2 rule 5). Typing it would destroy exactly the bytes the
    /// signature covers.
    /// </summary>
    [JsonPropertyName("declaredPurpose")] public JsonElement? DeclaredPurpose { get; set; }

    /// <summary>Observed-behaviour summary; null when absent. Read field-by-field in the v1.1 TBS.</summary>
    [JsonPropertyName("behavioralProfile")] public Dictionary<string, JsonElement>? BehavioralProfile { get; set; }

    /// <summary>Security-scan summary. Read field-by-field in the v1.1 TBS.</summary>
    [JsonPropertyName("scanSummary")] public Dictionary<string, JsonElement>? ScanSummary { get; set; }

    /// <summary>Discrete trust tier.</summary>
    [JsonPropertyName("trustLevel")] public int TrustLevel { get; set; }

    /// <summary>Continuous trust score. Canonicalized as a 6-decimal STRING, never a JSON number.</summary>
    [JsonPropertyName("trustScore")] public double TrustScore { get; set; }

    /// <summary>RFC 3339 issuance timestamp.</summary>
    [JsonPropertyName("issuedAt")] public string? IssuedAt { get; set; }

    /// <summary>RFC 3339 expiry timestamp.</summary>
    [JsonPropertyName("expiresAt")] public string? ExpiresAt { get; set; }

    /// <summary>DID of the issuing authority.</summary>
    [JsonPropertyName("issuerDid")] public string? IssuerDid { get; set; }

    /// <summary>Root-first chain of issuing authorities. Signed only in v1.1.</summary>
    [JsonPropertyName("issuerChain")] public List<string>? IssuerChain { get; set; }

    /// <summary>Jurisdictions the agent operates under.</summary>
    [JsonPropertyName("jurisdiction")] public List<string>? Jurisdiction { get; set; }

    /// <summary>Issuer-asserted revocation flag.</summary>
    [JsonPropertyName("revoked")] public bool Revoked { get; set; }

    /// <summary>The signatures over the canonical payload.</summary>
    [JsonPropertyName("signatures")] public List<AtxSignature>? Signatures { get; set; }
}
