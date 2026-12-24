using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace FastACME.Collector;

// Checks that one certificate is signed by the key of another. Supports the RSA PKCS#1 v1.5,
// RSASSA-PSS and ECDSA signature algorithms with SHA-256, SHA-384 and SHA-512.
internal static class CertificateSignature
{
    public static bool IssuedBy(X509Certificate2 subject, X509Certificate2 issuer)
    {
        if (!subject.IssuerName.RawData.AsSpan().SequenceEqual(issuer.SubjectName.RawData))
            return false;
        try
        {
            var reader = new AsnReader(subject.RawData, AsnEncodingRules.DER);
            var certificate = reader.ReadSequence();
            reader.ThrowIfNotEmpty();
            var signed = certificate.ReadEncodedValue();
            var algorithm = certificate.ReadSequence();
            string oid = algorithm.ReadObjectIdentifier();
            byte[] signature = certificate.ReadBitString(out int unused);
            certificate.ThrowIfNotEmpty();
            if (unused != 0)
                return false;
            switch (oid)
            {
                case "1.2.840.113549.1.1.10":
                    var hash = ReadPss(algorithm);
                    using (var rsa = issuer.GetRSAPublicKey())
                        return rsa != null && rsa.VerifyData(signed.Span, signature, hash, RSASignaturePadding.Pss);
                case "1.2.840.113549.1.1.11":
                case "1.2.840.113549.1.1.12":
                case "1.2.840.113549.1.1.13":
                    using (var rsa = issuer.GetRSAPublicKey())
                        return rsa != null && rsa.VerifyData(signed.Span, signature, Hash(oid), RSASignaturePadding.Pkcs1);
                case "1.2.840.10045.4.3.2":
                case "1.2.840.10045.4.3.3":
                case "1.2.840.10045.4.3.4":
                    using (var ecdsa = issuer.GetECDsaPublicKey())
                        return ecdsa != null && ecdsa.VerifyData(signed.Span, signature, Hash(oid),
                            DSASignatureFormat.Rfc3279DerSequence);
                default:
                    return false;
            }
        }
        catch (Exception e) when (e is AsnContentException or CryptographicException)
        {
            return false;
        }
    }

    // RFC 4055 parameters: the hash, the mask generation function and the salt length. RSASignaturePadding.Pss
    // stands for the usual combination: MGF1 with the same hash, and a salt of the length of the hash.
    private static HashAlgorithmName ReadPss(AsnReader algorithm)
    {
        static Asn1Tag Tag(int number) => new(TagClass.ContextSpecific, number, isConstructed: true);
        var parameters = algorithm.ReadSequence();
        string hash = parameters.ReadSequence(Tag(0)).ReadSequence().ReadObjectIdentifier();
        var mask = parameters.ReadSequence(Tag(1)).ReadSequence();
        var (name, length) = hash switch
        {
            "2.16.840.1.101.3.4.2.1" => (HashAlgorithmName.SHA256, 32),
            "2.16.840.1.101.3.4.2.2" => (HashAlgorithmName.SHA384, 48),
            "2.16.840.1.101.3.4.2.3" => (HashAlgorithmName.SHA512, 64),
            _ => throw new CryptographicException("Unsupported hash algorithm.")
        };
        if (mask.ReadObjectIdentifier() != "1.2.840.113549.1.1.8" || mask.ReadSequence().ReadObjectIdentifier() != hash ||
            !parameters.ReadSequence(Tag(2)).TryReadInt32(out int salt) || salt != length)
            throw new CryptographicException("Unsupported signature parameters.");
        return name;
    }

    private static HashAlgorithmName Hash(string oid) => oid switch
    {
        "1.2.840.113549.1.1.11" or "1.2.840.10045.4.3.2" => HashAlgorithmName.SHA256,
        "1.2.840.113549.1.1.12" or "1.2.840.10045.4.3.3" => HashAlgorithmName.SHA384,
        _ => HashAlgorithmName.SHA512
    };
}
