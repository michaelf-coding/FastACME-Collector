using System.Buffers.Binary;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

// A passkey that lives in memory. It answers the WebAuthn options of the dashboard the way a browser
// with a platform authenticator does. The settings make it misbehave.
internal sealed class SoftwarePasskey(string origin) : IDisposable
{
    private const byte UserPresent = 1, UserVerified = 4, BackupEligible = 8, BackedUp = 16, AttestedData = 64;

    private readonly ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    private string userHandle = "";

    public byte[] Id { get; } = RandomNumberGenerator.GetBytes(32);
    public string Key => Base64Url.EncodeToString(Id);
    public string Origin { get; set; } = origin;
    public string Domain { get; set; } = new Uri(origin).Host;
    public bool Verified { get; set; } = true;
    public bool CrossOrigin { get; set; }
    public uint Counter { get; set; }
    public string? UserHandle { get; set; }

    // Answers registration options with a new credential.
    public string Create(JsonElement options)
    {
        userHandle = options.GetProperty("user").GetProperty("id").GetString()!;
        var point = key.ExportParameters(false).Q;
        // A COSE key: EC2, ES256, P-256 and the two coordinates.
        byte[] publicKey = [0xA5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32, .. point.X!, 0x22, 0x58, 32, .. point.Y!];
        byte[] length = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(length, (ushort)Id.Length);
        byte[] data = [.. Data(AttestedData), .. new byte[16], .. length, .. Id, .. publicKey];
        byte[] attestation = [0xA3, .. Text("fmt"), .. Text("none"), .. Text("attStmt"), 0xA0, .. Text("authData"),
            0x59, (byte)(data.Length >> 8), (byte)data.Length, .. data];
        return Credential(new JsonObject
        {
            ["clientDataJSON"] = Base64Url.EncodeToString(ClientData("webauthn.create", options)),
            ["attestationObject"] = Base64Url.EncodeToString(attestation),
            ["transports"] = new JsonArray("internal")
        });
    }

    // Answers sign-in options with a signature. The change may alter the authenticator data afterwards.
    public string Get(JsonElement options, Action<byte[]>? change = null)
    {
        byte[] client = ClientData("webauthn.get", options);
        byte[] data = Data(0);
        byte[] signature = key.SignData([.. data, .. SHA256.HashData(client)], HashAlgorithmName.SHA256,
            DSASignatureFormat.Rfc3279DerSequence);
        change?.Invoke(data);
        return Credential(new JsonObject
        {
            ["clientDataJSON"] = Base64Url.EncodeToString(client),
            ["authenticatorData"] = Base64Url.EncodeToString(data),
            ["signature"] = Base64Url.EncodeToString(signature),
            ["userHandle"] = UserHandle ?? userHandle
        });
    }

    private byte[] Data(byte flags)
    {
        byte[] counter = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(counter, Counter);
        flags |= UserPresent | BackupEligible | BackedUp;
        return [.. SHA256.HashData(Encoding.UTF8.GetBytes(Domain)), Verified ? (byte)(flags | UserVerified) : flags, .. counter];
    }

    private byte[] ClientData(string type, JsonElement options) => Encoding.UTF8.GetBytes(new JsonObject
    {
        ["type"] = type, ["challenge"] = options.GetProperty("challenge").GetString(), ["origin"] = Origin,
        ["crossOrigin"] = CrossOrigin
    }.ToJsonString());

    private string Credential(JsonObject response) => new JsonObject
    {
        ["id"] = Key, ["rawId"] = Key, ["type"] = "public-key", ["response"] = response,
        ["authenticatorAttachment"] = "platform", ["clientExtensionResults"] = new JsonObject()
    }.ToJsonString();

    // A CBOR text string of fewer than 24 characters.
    private static byte[] Text(string value) => [(byte)(0x60 + value.Length), .. Encoding.ASCII.GetBytes(value)];

    public void Dispose() => key.Dispose();
}
