using System.Security.Cryptography;
using FastACME.Reporting;

// RFC 9180, appendix A.3.2: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-128-GCM in mode_psk.
// The values are the published test vectors. They check the key schedule, the first message
// and the secret export independently of this implementation.
internal static class CipherTests
{
    private const string Info = "4f6465206f6e2061204772656369616e2055726e";
    private const string SkEm = "57427244f6cc016cddf1c19c8973b4060aa13579b4c067fd5d93a5d74e32a90f";
    private const string PkEm = "04305d35563527bce037773d79a13deabed0e8e7cde61eecee403496959e89e4d0ca701726696d1485137ccb5341b3c1c7aaee90a4a02449725e744b1193b53b5f";
    private const string SkRm = "438d8bcef33b89e0e9ae5eb0957c353c25a94584b0dd59c991372a75b43cb661";
    private const string PkRm = "040d97419ae99f13007a93996648b2674e5260a8ebd2b822e84899cd52d87446ea394ca76223b76639eccdf00e1967db10ade37db4e7db476261fcc8df97c5ffd1";
    private const string Psk = "0247fd33b913760fa1fa51e1892d9f307fbe65eb171e8132c2af18555a738b82";
    private const string PskId = "456e6e796e20447572696e206172616e204d6f726961";
    private const string Plaintext = "4265617574792069732074727574682c20747275746820626561757479";
    private const string Aad = "436f756e742d30";
    private const string Ciphertext = "90c4deb5b75318530194e4bb62f890b019b1397bbf9d0d6eb918890e1fb2be1ac2603193b60a49c2126b75d0eb";

    private static readonly (string Context, string Value)[] Exports =
    [
        ("", "a115a59bf4dd8dc49332d6a0093af8efca1bcbfd3627d850173f5c4a55d0c185"),
        ("00", "4517eaede0669b16aac7c92d5762dd459c301fa10e02237cd5aeb9be969430c4"),
        ("54657374436f6e74657874", "164e02144d44b607a7722e58b0f4156e67c0c2874d74cf71da6ca48a4cbdc5e0")
    ];

    public static void Run()
    {
        using var ephemeral = Key(SkEm, PkEm);
        using var recipient = Key(SkRm, PkRm);
        Check(Convert.ToHexString(ReportCipher.Point(ephemeral)).Equals(PkEm, StringComparison.OrdinalIgnoreCase) &&
            Convert.ToHexString(ReportCipher.Point(recipient)).Equals(PkRm, StringComparison.OrdinalIgnoreCase),
            "vector key pairs");

        // Sender: agreement of the ephemeral private key with the recipient public key.
        byte[] dh = ephemeral.DeriveRawSecretAgreement(recipient.PublicKey);
        using var sender = new ReportCipher(dh, Hex(PkEm), Hex(PkRm), Hex(Psk), Hex(PskId), Hex(Info));
        Check(Convert.ToHexString(sender.Seal(Hex(Plaintext), Hex(Aad))).Equals(Ciphertext, StringComparison.OrdinalIgnoreCase),
            "first message ciphertext");
        foreach (var (context, value) in Exports)
            Check(Convert.ToHexString(sender.Export(Hex(context), 32)).Equals(value, StringComparison.OrdinalIgnoreCase),
                $"secret export with context '{context}'");

        // Recipient: the same agreement from the other side opens the message.
        byte[] received = recipient.DeriveRawSecretAgreement(ephemeral.PublicKey);
        using var opener = new ReportCipher(received, Hex(PkEm), Hex(PkRm), Hex(Psk), Hex(PskId), Hex(Info));
        Check(opener.Open(Hex(Ciphertext), Hex(Aad)).AsSpan().SequenceEqual(Hex(Plaintext)), "recipient opens the message");
        Reject(() => opener.Open(Hex(Ciphertext), Hex("436f756e742d31")), "wrong associated data");
        using var wrongPsk = new ReportCipher(received, Hex(PkEm), Hex(PkRm), new byte[32], Hex(PskId), Hex(Info));
        Reject(() => wrongPsk.Open(Hex(Ciphertext), Hex(Aad)), "wrong pre-shared key");
    }

    private static ECDiffieHellman Key(string privateKey, string publicKey)
    {
        byte[] point = Hex(publicKey);
        return ECDiffieHellman.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            D = Hex(privateKey),
            Q = new ECPoint { X = point[1..33], Y = point[33..] }
        });
    }

    private static byte[] Hex(string text) => Convert.FromHexString(text);

    private static void Check(bool passed, string name) => Test.Check(passed, name);

    private static void Reject(Action operation, string name)
    {
        try
        {
            operation();
            Check(false, name);
        }
        catch (Exception e) when (e is CryptographicException or AuthenticationTagMismatchException)
        {
            Check(true, name);
        }
    }
}
