using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using FastACME.Updates;

internal static class UpdateManifestTests
{
    // The shape that .github/scripts/update_manifest.py writes.
    private const string Valid = """
        {
          "v": 1,
          "product": "fastacme-collector",
          "version": "1.4.0",
          "published": "2027-01-20T12:00:00Z",
          "notes": "https://github.com/michaelf-coding/FastACME-Collector/releases/tag/v1.4.0",
          "security": true,
          "oneClick": true,
          "rollbackSafe": false,
          "minUpdateFrom": "1.3.0",
          "requires": { "fastacme": "2.8.0" },
          "files": [
            { "name": "FastACME-Collector.v1.4.0.linux-x64.tar.gz", "kind": "archive", "rid": "linux-x64",
              "size": 48050029, "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" }
          ]
        }
        """;

    public static void Run()
    {
        using var current = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var next = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string[] keys = [Public(current), Public(next)];
        byte[] data = Encoding.UTF8.GetBytes(Valid);

        var manifest = UpdateManifest.Verify(data, Sign(current, data), UpdateManifest.Collector, keys);
        Check(manifest.Version == new Version(1, 4, 0) && manifest.MinUpdateFrom == new Version(1, 3, 0) &&
            manifest.Published == new DateTimeOffset(2027, 1, 20, 12, 0, 0, TimeSpan.Zero) &&
            manifest is { Security: true, OneClick: true, RollbackSafe: false } &&
            manifest.Requires["fastacme"] == new Version(2, 8, 0), "release fields");
        Check(manifest.Files is [{ Kind: "archive", Rid: "linux-x64", Plugin: null, Size: 48050029 }], "release files");
        Check(manifest.Sha256 == Convert.ToHexStringLower(SHA256.HashData(data)), "manifest digest");
        Check(UpdateManifest.Verify(data, Sign(next, data), UpdateManifest.Collector, keys) != null, "replacement key");

        void Refuse(byte[] content, byte[] signature, string name) => Refused(
            () => UpdateManifest.Verify(content, signature, UpdateManifest.Collector, keys), name);
        Refuse(data, Sign(other, data), "unknown key");
        Refuse([.. data, (byte)' '], Sign(current, data), "changed manifest");
        Refuse(data, [], "missing signature");
        Refuse(data, new byte[70], "malformed signature");
        Refuse(data, current.SignData(data, HashAlgorithmName.SHA256), "signature in another encoding");
        Refuse(new byte[UpdateManifest.MaxManifestBytes + 1], Sign(current, data), "oversized manifest");
        Refused(() => UpdateManifest.Verify(data, Sign(current, data),
            UpdateManifest.Collector), "test key is not a release key");
        Refused(() => UpdateManifest.Verify(data, Sign(current, data),
            UpdateManifest.FastAcme, keys), "manifest for another product");

        // Signed but unusable content.
        void RefuseChange(string name, Action<JsonObject> change)
        {
            var node = JsonNode.Parse(Valid)!.AsObject();
            change(node);
            byte[] changed = Encoding.UTF8.GetBytes(node.ToJsonString());
            Refuse(changed, Sign(current, changed), name);
        }
        RefuseChange("newer format", n => n["v"] = 2);
        RefuseChange("prerelease version", n => n["version"] = "1.4.0-rc.1");
        RefuseChange("short version", n => n["minUpdateFrom"] = "1.3");
        RefuseChange("notes on another site", n => n["notes"] = "https://example.com/");
        RefuseChange("no files", n => n["files"] = new JsonArray());
        RefuseChange("missing field", n => n.Remove("oneClick"));
        RefuseChange("wrong type", n => n["security"] = "yes");
        RefuseChange("duplicate file", n => n["files"]!.AsArray().Add(n["files"]![0]!.DeepClone()));
        foreach (var name in new[] { "../a.zip", "a/b.zip", "a\\b.zip", ".hidden", "a..zip", "a.", "a b.zip", "C:a" })
            RefuseChange($"file name {name}", n => n["files"]![0]!["name"] = name);
        RefuseChange("zero size", n => n["files"]![0]!["size"] = 0);
        RefuseChange("uppercase digest", n => n["files"]![0]!["sha256"] = new string('A', 64));
        byte[] duplicate = Encoding.UTF8.GetBytes(Valid.Replace("\"v\": 1,", "\"v\": 1, \"v\": 1,"));
        Refuse(duplicate, Sign(current, duplicate), "duplicate property");

        foreach (var text in new[] { null, "", "1", "1.2", "1.2.3.4", "01.2.3", "1.2.3 ", "+1.2.3", "v1.2.3" })
            Check(!UpdateManifest.TryParseVersion(text, out _), $"version '{text}' refused");
    }

    private static void Check(bool passed, string name) => Test.Check(passed, name);

    private static void Refused(Action operation, string name) => Test.Reject<UpdateManifestException>(operation, name);

    private static string Public(ECDsa key) => Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());

    private static byte[] Sign(ECDsa key, byte[] data) =>
        key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
}
