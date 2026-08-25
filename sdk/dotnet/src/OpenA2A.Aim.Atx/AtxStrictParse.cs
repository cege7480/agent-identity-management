using System.Globalization;
using System.Text;
using System.Text.Json;

namespace OpenA2A.Aim.Atx;

/// <summary>
/// Strict pre-parse for ATX credentials: rejects a credential carrying a duplicate object
/// member at ANY depth, where "duplicate" is judged under the field folding a lenient
/// consumer's JSON parser would apply.
/// </summary>
/// <remarks>
/// <para>
/// Every ATX field feeds a signed canonical form — the v1.1 JCS(TBS) projection, the v1.0
/// pipe fields — so there is no layer with sanctioned RFC 7519 last-wins semantics. A
/// duplicate member anywhere in the credential is the RFC 8259 §4 first-wins/last-wins
/// parser-divergence smuggling split and MUST be rejected before any field is interpreted.
/// This mirrors the strict parse in the reference verifiers (atx-conformance
/// <c>verifiers/go</c>, <c>verifiers/python</c>) and <c>opena2a-registry/pkg/atcverify</c>.
/// </para>
/// <para>
/// Folding matters because a lenient struct/case-insensitive parser collapses a case-variant
/// pair like <c>{"trustLevel":9,"TRUSTLEVEL":1}</c> to one field, last wins — and
/// <c>System.Text.Json</c>'s own deserializer is case-INSENSITIVE by default, so it is
/// exactly such a parser. An exact-name-only duplicate check would miss that collapse, so
/// this scan folds member names (matching the Go reference verifier's <c>foldKey</c>) and
/// catches both exact duplicates and fold-colliding case variants in one pass.
/// </para>
/// </remarks>
public static class AtxStrictParse
{
    /// <summary>
    /// Nesting bound. <c>Utf8JsonReader</c> defaults to 64, which is lower than Jackson's
    /// 1000; the Java SDK relies on Jackson's limit to make its recursion safe, so this
    /// implementation states the bound explicitly rather than inheriting a different one
    /// silently. Exceeding it surfaces as a rejection, not a stack overflow.
    /// </summary>
    internal const int MaxDepth = 256;

    /// <summary>
    /// Scans raw ATX credential JSON for a member name that collides — under field folding —
    /// with an earlier member of the same object, at any depth, and returns the first such
    /// name. Returns null when the credential has no duplicate members.
    /// </summary>
    /// <exception cref="JsonException">
    /// The bytes are not well-formed JSON, are empty, or exceed <see cref="MaxDepth"/>. The
    /// caller surfaces that as a rejection.
    /// </exception>
    public static string? FirstDuplicateMember(ReadOnlySpan<byte> credentialJson)
    {
        var reader = new Utf8JsonReader(
            credentialJson,
            new JsonReaderOptions
            {
                MaxDepth = MaxDepth,
                CommentHandling = JsonCommentHandling.Disallow,
                AllowTrailingCommas = false,
            });

        if (!reader.Read())
        {
            throw new JsonException("empty credential");
        }

        // One stack frame per open object, holding that object's seen fold keys. An explicit
        // stack rather than recursion: the depth limit is data-controlled, and a recursive
        // scan would turn a deep credential into a stack overflow, which is not a rejection.
        var scopes = new Stack<HashSet<string>>();

        do
        {
            switch (reader.TokenType)
            {
                case JsonTokenType.StartObject:
                    scopes.Push(new HashSet<string>(StringComparer.Ordinal));
                    break;

                case JsonTokenType.EndObject:
                    scopes.Pop();
                    break;

                case JsonTokenType.PropertyName:
                    var name = reader.GetString() ?? "";
                    if (!scopes.Peek().Add(FoldKey(name)))
                    {
                        return name;
                    }
                    break;
            }
        }
        while (reader.Read());

        return null;
    }

    /// <summary>
    /// Folds a JSON member name the way a lenient JSON-to-struct parser folds field names:
    /// ASCII letters lowercased, plus the two non-ASCII letters that fold onto ASCII (Kelvin
    /// sign U+212A → k, long s U+017F → s); any other code point via simple 1:1 case mapping,
    /// matching the <c>unicode.ToLower</c> used by the Go reference verifier's
    /// <c>foldKey</c>.
    /// </summary>
    /// <remarks>
    /// Two names with the same fold key are the same field to such a parser, so treating them
    /// as a duplicate here catches the case-variant collapse. Real ATX member names are ASCII,
    /// so the fold is exact on every honest credential — the machinery exists entirely for
    /// dishonest ones.
    /// <para>
    /// Invariant culture, explicitly: a culture-sensitive lowercase maps I to ı in Turkish,
    /// which would make the fold — and therefore which credentials verify — depend on the
    /// machine's locale.
    /// </para>
    /// </remarks>
    internal static string FoldKey(string s)
    {
        var builder = new StringBuilder(s.Length);

        for (var i = 0; i < s.Length;)
        {
            int codePoint;
            if (char.IsHighSurrogate(s[i]) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1]))
            {
                codePoint = char.ConvertToUtf32(s[i], s[i + 1]);
                i += 2;
            }
            else
            {
                codePoint = s[i];
                i += 1;
            }

            switch (codePoint)
            {
                case >= 'A' and <= 'Z':
                    builder.Append((char)(codePoint + ('a' - 'A')));
                    break;
                case 0x212A: // Kelvin sign -> k
                    builder.Append('k');
                    break;
                case 0x017F: // latin small letter long s -> s
                    builder.Append('s');
                    break;
                case <= 0xFFFF:
                    builder.Append(char.ToLower((char)codePoint, CultureInfo.InvariantCulture));
                    break;
                default:
                    // Outside the BMP there is no simple 1:1 lowering in char.ToLower, and Go's
                    // unicode.ToLower does apply one. Rune covers the same table.
                    builder.Append(System.Text.Rune.ToLowerInvariant(new System.Text.Rune(codePoint)).ToString());
                    break;
            }
        }

        return builder.ToString();
    }
}
