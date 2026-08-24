using System.Text;
using System.Text.Json;
using Xunit;

namespace OpenA2A.Aim.Atx.Tests;

/// <summary>
/// The strict parse is the only guard standing between a signed credential and RFC 8259 §4
/// duplicate-name parser divergence. Two fixtures cover it end to end; these cover the fold
/// rules directly, because the fold is where an implementation quietly disagrees with Go.
/// </summary>
public class StrictParseTests
{
    private static string? FirstDuplicate(string json)
        => AtxStrictParse.FirstDuplicateMember(Encoding.UTF8.GetBytes(json));

    [Fact]
    public void CleanCredentialHasNoDuplicate()
        => Assert.Null(FirstDuplicate("""{"a":1,"b":{"c":2},"d":[{"e":3},{"e":4}]}"""));

    /// <summary>Two objects in an array may each carry the same member; that is not a duplicate.</summary>
    [Fact]
    public void SiblingObjectsMaySharememberNames()
        => Assert.Null(FirstDuplicate("""[{"x":1},{"x":2}]"""));

    [Fact]
    public void ExactDuplicateIsFound()
        => Assert.Equal("trustLevel", FirstDuplicate("""{"trustLevel":9,"trustLevel":1}"""));

    /// <summary>
    /// The case that motivates folding at all: a case-insensitive deserializer — which
    /// System.Text.Json is by default — collapses these two to one field, last wins. An
    /// exact-name-only check would pass this credential through with a trustLevel the
    /// signature never covered.
    /// </summary>
    [Fact]
    public void CaseVariantIsADuplicate()
        => Assert.Equal("TRUSTLEVEL", FirstDuplicate("""{"trustLevel":9,"TRUSTLEVEL":1}"""));

    /// <summary>
    /// The two non-ASCII code points that fold onto ASCII letters. Without these, U+212A
    /// smuggles a second "trustLevel" past the scan.
    /// </summary>
    [Theory]
    [InlineData("K")] // Kelvin sign -> k
    [InlineData("K")]
    public void KelvinSignFoldsOntoK(string k)
        => Assert.NotNull(FirstDuplicate($$"""{"key":1,"{{k}}ey":2}"""));

    [Fact]
    public void LongSFoldsOntoS()
        => Assert.NotNull(FirstDuplicate("""{"scan":1,"ſcan":2}"""));

    /// <summary>Duplicates nested at any depth must be found, not just at the top level.</summary>
    [Fact]
    public void NestedDuplicateIsFound()
        => Assert.Equal("hma", FirstDuplicate("""{"scanSummary":{"hma":"passed","hma":"failed"}}"""));

    [Fact]
    public void DuplicateInsideArrayElementIsFound()
        => Assert.Equal("n", FirstDuplicate("""{"a":[1,{"n":1,"n":2}]}"""));

    /// <summary>
    /// Malformed JSON throws rather than returning null; the verifier turns that into a
    /// Malformed rejection. Returning null would report "no duplicates" for bytes that were
    /// never parsed.
    /// </summary>
    [Theory]
    [InlineData("")]
    [InlineData("{")]
    [InlineData("{\"a\":}")]
    [InlineData("{\"a\":1,}")]
    public void MalformedJsonThrows(string json)
        => Assert.ThrowsAny<JsonException>(() => FirstDuplicate(json));

    /// <summary>
    /// Depth is bounded, and exceeding it throws rather than overflowing the stack. The Java
    /// SDK inherits Jackson's limit of 1000; this implementation states its own, so the bound
    /// is a decision rather than an accident of the JSON library.
    /// </summary>
    [Fact]
    public void ExcessiveNestingThrowsRatherThanOverflowing()
    {
        var deep = new string('[', 400) + new string(']', 400);

        Assert.ThrowsAny<JsonException>(() => FirstDuplicate(deep));
    }

    /// <summary>
    /// The fold must be culture-invariant. A culture-sensitive lowercase maps 'I' to 'ı' under
    /// tr-TR, which would make the set of credentials a machine accepts depend on its locale —
    /// a security property varying by regional settings.
    /// </summary>
    [Fact]
    public void FoldIsCultureInvariant()
    {
        var previous = Thread.CurrentThread.CurrentCulture;
        try
        {
            Thread.CurrentThread.CurrentCulture = new System.Globalization.CultureInfo("tr-TR");

            Assert.Equal("i", AtxStrictParse.FoldKey("I"));
            Assert.NotNull(FirstDuplicate("""{"id":1,"ID":2}"""));
        }
        finally
        {
            Thread.CurrentThread.CurrentCulture = previous;
        }
    }

    /// <summary>
    /// Surrogate pairs must not be split. Folding half a pair produces a different key and
    /// could either miss a duplicate or invent one.
    /// </summary>
    [Fact]
    public void AstralCodePointsSurviveFolding()
    {
        const string astral = "\U0001F600"; // grinning face, outside the BMP

        Assert.Equal(astral, AtxStrictParse.FoldKey(astral));
        Assert.Null(FirstDuplicate($$"""{"{{astral}}":1,"b":2}"""));
    }

    /// <summary>
    /// The end-to-end shape: a duplicate must be reported as Malformed by the verifier, with
    /// the offending member NAMED. An unnamed rejection sends the reader to the whole document.
    /// </summary>
    [Fact]
    public void VerifierNamesTheDuplicateMember()
    {
        var verifier = new LocalAtxVerifier(new AtxTrustAnchors([], [], null, TimeProvider.System));

        var result = verifier.Verify("""{"atcVersion":"1.1","trustLevel":9,"TRUSTLEVEL":1}""");

        Assert.False(result.Valid);
        Assert.Equal(RejectCategory.Malformed, result.RejectCategory);
        Assert.Contains("TRUSTLEVEL", result.Reason!, StringComparison.Ordinal);
    }
}
