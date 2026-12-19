using System.Buffers.Binary;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace FastACME.Collector;

// SChannel serves only certificates whose private key is persisted. Loading a PFX with a persisted
// key writes a randomly named key file that only Dispose removes, so every process that stops
// without disposing leaves one behind. The collector instead stores the key of each certificate
// once, under a name derived from the certificate, and reuses it on every load.
[SupportedOSPlatform("windows")]
internal static class WindowsKeys
{
    private const string Prefix = "FastACME-Collector-";

    // Fixtures can take ownership at creation without claiming keys reopened by Persist.
    internal static Func<CngAlgorithm, string, CngKeyCreationParameters, CngKey> CreateNamedKey { get; set; } = CngKey.Create;

    public static string Name(X509Certificate2 certificate) =>
        Prefix + certificate.GetCertHashString(HashAlgorithmName.SHA256);

    // Returns a copy of the certificate bound to its named key. The input carries an exportable private key.
    public static X509Certificate2 Persist(X509Certificate2 certificate)
    {
        string name = Name(certificate);
        if (CngKey.Exists(name))
        {
            using var existing = CngKey.Open(name);
            try
            {
                return Bind(certificate, existing);
            }
            catch (Exception e) when (e is CryptographicException or ArgumentException)
            {
                existing.Delete(); // A key with this name that does not match is replaced.
            }
        }
        using var created = Create(certificate, name);
        return Bind(certificate, created);
    }

    public static void Delete(string name)
    {
        try
        {
            if (CngKey.Exists(name))
                CngKey.Open(name).Delete();
        }
        catch (CryptographicException)
        {
            // A key in use by another process is removed at a later cleanup.
        }
    }

    private static X509Certificate2 Bind(X509Certificate2 certificate, CngKey key)
    {
        // CopyWithPrivateKey requires a certificate without a private key.
        using var publicOnly = X509CertificateLoader.LoadCertificate(certificate.RawData);
        if (key.AlgorithmGroup == CngAlgorithmGroup.Rsa)
        {
            using var rsa = new RSACng(key);
            return publicOnly.CopyWithPrivateKey(rsa);
        }
        using var ecdsa = new ECDsaCng(key);
        return publicOnly.CopyWithPrivateKey(ecdsa);
    }

    private static CngKey Create(X509Certificate2 certificate, string name)
    {
        CngAlgorithm algorithm;
        string format;
        byte[] blob;
        using (var ecdsa = certificate.GetECDsaPrivateKey())
        using (var rsa = ecdsa == null ? certificate.GetRSAPrivateKey() : null)
        {
            if (ecdsa != null)
            {
                var p = ecdsa.ExportParameters(true);
                (algorithm, uint magic, int size) = p.Curve.Oid.Value switch
                {
                    "1.2.840.10045.3.1.7" => (CngAlgorithm.ECDsaP256, 0x32534345u, 32),
                    "1.3.132.0.34" => (CngAlgorithm.ECDsaP384, 0x34534345u, 48),
                    "1.3.132.0.35" => (CngAlgorithm.ECDsaP521, 0x36534345u, 66),
                    _ => throw new CryptographicException("Unsupported curve.")
                };
                // BCRYPT_ECCKEY_BLOB followed by X, Y and D.
                blob = Concat(Header(magic, (uint)size), Pad(p.Q.X!, size), Pad(p.Q.Y!, size), Pad(p.D!, size));
                CryptographicOperations.ZeroMemory(p.D);
                format = CngKeyBlobFormat.EccPrivateBlob.Format;
            }
            else if (rsa != null)
            {
                var p = rsa.ExportParameters(true);
                // BCRYPT_RSAKEY_BLOB with magic RSA2, followed by exponent, modulus and both primes.
                blob = Concat(Header(0x32415352u, (uint)(p.Modulus!.Length * 8), (uint)p.Exponent!.Length,
                    (uint)p.Modulus.Length, (uint)p.P!.Length, (uint)p.Q!.Length), p.Exponent, p.Modulus, p.P, p.Q);
                foreach (var part in new[] { p.D, p.P, p.Q, p.DP, p.DQ, p.InverseQ })
                    CryptographicOperations.ZeroMemory(part);
                algorithm = CngAlgorithm.Rsa;
                format = "RSAPRIVATEBLOB";
            }
            else
            {
                throw new CryptographicException("The certificate has no supported private key.");
            }
        }
        try
        {
            var parameters = new CngKeyCreationParameters
            {
                ExportPolicy = CngExportPolicies.None,
                KeyCreationOptions = CngKeyCreationOptions.OverwriteExistingKey,
                KeyUsage = CngKeyUsages.AllUsages,
                Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider
            };
            // A key blob set as a property before finalization becomes the key material.
            parameters.Parameters.Add(new CngProperty(format, blob, CngPropertyOptions.None));
            return CreateNamedKey(algorithm, name, parameters);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(blob);
        }
    }

    private static byte[] Header(params uint[] values)
    {
        var bytes = new byte[values.Length * 4];
        for (int i = 0; i < values.Length; ++i)
            BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(i * 4), values[i]);
        return bytes;
    }

    private static byte[] Pad(byte[] value, int size)
    {
        if (value.Length > size) throw new CryptographicException();
        var padded = new byte[size];
        value.CopyTo(padded, size - value.Length);
        return padded;
    }

    private static byte[] Concat(params byte[][] parts)
    {
        var bytes = new byte[parts.Sum(p => p.Length)];
        int offset = 0;
        foreach (var part in parts)
        {
            part.CopyTo(bytes, offset);
            offset += part.Length;
        }
        return bytes;
    }
}
