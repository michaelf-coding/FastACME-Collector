// Signed release manifest. Keep identical in FastACME and FastACME-Collector.
// The format is specified in docs/update-manifest.md of FastACME-Collector.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;

namespace FastACME.Updates;

/// <summary>The manifest is malformed, not signed by a release key or not for this product.</summary>
internal sealed class UpdateManifestException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>One installable file of a release.</summary>
/// <param name="Name">Plain file name of the release asset.</param>
/// <param name="Kind">pluggable, trimmed, plugin, archive, deb or installer.</param>
/// <param name="Rid">Runtime identifier, where the file is built for one.</param>
/// <param name="Plugin">Plugin name, for a plugin archive.</param>
internal sealed record UpdateFile(string Name, string Kind, string? Rid, string? Plugin, long Size, string Sha256);

/// <summary>
/// Describes one release and how installed copies may update to it. An instance exists only
/// after its signature was verified against a release key.
/// </summary>
internal sealed class UpdateManifest
{
    internal const string FastAcme = "fastacme", Collector = "fastacme-collector";
    internal const string FileName = "update-manifest.json", SignatureName = FileName + ".sig";
    internal const int MaxManifestBytes = 256 * 1024, MaxSignatureBytes = 72, MaxFiles = 500;
    internal const long MaxFileBytes = 512L * 1024 * 1024;

    // Public keys that may sign a release: the current key, then its replacement. The
    // replacement is trusted in advance so that installed copies accept it after a rotation.
    private static readonly string[] ReleaseKeys =
    [
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAv9BbyK8sIysGKx3OjNjveRhGnyUDB6ffbYICdBkTfJvzce+tcAezPWN66KGD6kVlT30dKjVppq/L4as2+Wvbg==",
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE6naqQ8oNv0JqVs1WaRdXIc4wmYHF4/PB0ydfsKgKdwy8Nw1OtUepLSH6IHDXZw+aI7qtfu0TNa3cBAxdj6z5wg=="
    ];

    internal required string Product { get; init; }
    internal required Version Version { get; init; }
    internal required DateTimeOffset Published { get; init; }
    internal required string Notes { get; init; }

    /// <summary>The release fixes a security problem.</summary>
    internal required bool Security { get; init; }

    /// <summary>False when the release needs manual steps, so programs must not install it themselves.</summary>
    internal required bool OneClick { get; init; }

    /// <summary>False when the previous version cannot read data written by this release.</summary>
    internal required bool RollbackSafe { get; init; }

    /// <summary>Oldest installed version that may update directly to this release.</summary>
    internal required Version MinUpdateFrom { get; init; }

    /// <summary>Oldest version of the other product that works with this release.</summary>
    internal required IReadOnlyDictionary<string, Version> Requires { get; init; }

    internal required IReadOnlyList<UpdateFile> Files { get; init; }

    /// <summary>SHA-256 of the signed bytes, in lowercase hexadecimal.</summary>
    internal required string Sha256 { get; init; }

    /// <summary>Address of the page that lists the releases of a product.</summary>
    internal static string Releases(string product) => "https://github.com/michaelf-coding/" + product switch
    {
        FastAcme => "FastACME",
        Collector => "FastACME-Collector",
        _ => throw new ArgumentOutOfRangeException(nameof(product))
    } + "/releases";

    /// <summary>Checks the signature first and reads the manifest only if a release key made it.</summary>
    internal static UpdateManifest Verify(ReadOnlySpan<byte> manifest, ReadOnlySpan<byte> signature, string product) =>
        Verify(manifest, signature, product, ReleaseKeys);

    internal static UpdateManifest Verify(ReadOnlySpan<byte> manifest, ReadOnlySpan<byte> signature, string product,
        IEnumerable<string> keys)
    {
        if (manifest.Length is 0 or > MaxManifestBytes || signature.Length is 0 or > MaxSignatureBytes)
        {
            throw new UpdateManifestException("The update manifest or its signature has an invalid size.");
        }
        var signed = false;
        foreach (var key in keys)
        {
            using var verifier = ECDsa.Create();
            verifier.ImportSubjectPublicKeyInfo(Convert.FromBase64String(key), out _);
            signed |= verifier.VerifyData(manifest, signature, HashAlgorithmName.SHA256,
                DSASignatureFormat.Rfc3279DerSequence);
        }
        if (!signed)
        {
            throw new UpdateManifestException("The update manifest is not signed by a FastACME release key.");
        }
        try
        {
            return Read(manifest, product);
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or KeyNotFoundException or FormatException)
        {
            throw new UpdateManifestException("The update manifest is malformed.", e);
        }
    }

    /// <summary>
    /// Accepts major.minor.patch in canonical form. The result has no revision, so compare it
    /// only with other results of this method.
    /// </summary>
    internal static bool TryParseVersion(string? text, out Version version)
    {
        version = new Version(0, 0, 0);
        if (text is null or { Length: > 17 } || !Version.TryParse(text, out var parsed) || parsed.Build < 0 ||
            parsed.Revision >= 0 || parsed.ToString(3) != text)
        {
            return false;
        }
        version = parsed;
        return true;
    }

    private static UpdateManifest Read(ReadOnlySpan<byte> manifest, string product)
    {
        using var document = JsonDocument.Parse(manifest.ToArray(),
            new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 8 });
        var root = document.RootElement;
        if (root.GetProperty("v").GetInt32() != 1)
        {
            throw new UpdateManifestException("The update manifest needs a newer version of this program.");
        }
        if (Text(root, "product") != product)
        {
            throw new UpdateManifestException("The update manifest is for another product.");
        }
        var version = VersionOf(root.GetProperty("version"));
        var notes = Text(root, "notes");
        if (notes != $"{Releases(product)}/tag/v{version}")
        {
            throw new FormatException("notes");
        }
        var files = root.GetProperty("files").EnumerateArray().Select(FileOf).ToArray();
        if (files.Length is 0 or > MaxFiles ||
            files.DistinctBy(f => f.Name, StringComparer.OrdinalIgnoreCase).Count() != files.Length)
        {
            throw new FormatException("files");
        }
        return new UpdateManifest
        {
            Product = product,
            Version = version,
            Published = DateTimeOffset.ParseExact(Text(root, "published"), "yyyy-MM-dd'T'HH:mm:ss'Z'",
                CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal),
            Notes = notes,
            Security = root.GetProperty("security").GetBoolean(),
            OneClick = root.GetProperty("oneClick").GetBoolean(),
            RollbackSafe = root.GetProperty("rollbackSafe").GetBoolean(),
            MinUpdateFrom = VersionOf(root.GetProperty("minUpdateFrom")),
            Requires = root.GetProperty("requires").EnumerateObject()
                .ToDictionary(p => p.Name, p => VersionOf(p.Value), StringComparer.Ordinal),
            Files = files,
            Sha256 = Convert.ToHexStringLower(SHA256.HashData(manifest))
        };
    }

    private static UpdateFile FileOf(JsonElement file)
    {
        var name = Text(file, "name");
        var size = file.GetProperty("size").GetInt64();
        var sha256 = Text(file, "sha256");
        // The name becomes part of an address and a local path.
        if (name.Length > 200 || !char.IsAsciiLetterOrDigit(name[0]) || name.Contains("..", StringComparison.Ordinal) ||
            name.EndsWith('.') || !name.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_') ||
            size is <= 0 or > MaxFileBytes || sha256.Length != 64 || !sha256.All(char.IsAsciiHexDigitLower))
        {
            throw new FormatException("files");
        }
        return new UpdateFile(name, Text(file, "kind"), Optional(file, "rid"), Optional(file, "plugin"), size, sha256);
    }

    private static string Text(JsonElement element, string name) =>
        element.GetProperty(name).GetString() is { Length: > 0 } text ? text : throw new FormatException(name);

    private static string? Optional(JsonElement element, string name) =>
        element.TryGetProperty(name, out _) ? Text(element, name) : null;

    private static Version VersionOf(JsonElement element) =>
        TryParseVersion(element.GetString(), out var version) ? version : throw new FormatException("version");
}
