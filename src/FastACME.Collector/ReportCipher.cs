// FastACME reporting protocol, versions 1 and 2. Keep identical in FastACME and FastACME-Collector.
// The wire format is specified in docs/protocol.md of FastACME-Collector.
using System;
using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace FastACME.Reporting;

// RFC 9180, section 5.1, mode_psk. Exactly one message per ephemeral key.
// DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-128-GCM. See RFC 9180 A.3.2.
internal sealed class ReportCipher : IDisposable
{
    private static readonly byte[] Kem = [.. "KEM"u8, 0, 16];
    private static readonly byte[] Suite = [.. "HPKE"u8, 0, 16, 0, 1, 0, 1];
    private readonly byte[] key;
    private readonly byte[] nonce;
    private readonly byte[] response;
    private readonly byte[] exporter;

    internal ReportCipher(ReadOnlySpan<byte> agreement, byte[] enc, byte[] recipient, byte[] psk,
        byte[] pskId, byte[] info)
    {
        var prk = Extract(Kem, [], "eae_prk", agreement);
        var shared = Expand(Kem, prk, "shared_secret", [.. enc, .. recipient], 32);
        byte[] context = [1, .. Extract(Suite, [], "psk_id_hash", pskId), .. Extract(Suite, [], "info_hash", info)];
        byte[] secret = Extract(Suite, shared, "secret", psk);
        try
        {
            exporter = Expand(Suite, secret, "exp", context, 32);
            key = Expand(Suite, secret, "key", context, 16);
            nonce = Expand(Suite, secret, "base_nonce", context, 12);
            response = Expand(Suite, exporter, "sec", "FastACME/v1/ack"u8, 28);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(prk);
            CryptographicOperations.ZeroMemory(shared);
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    // The header marker selects the protocol version and its domain separation label.
    internal static ReportCipher Create(ECDiffieHellman own, ECDiffieHellman peer, bool sender,
        byte[] psk, byte[] id, byte[] header)
    {
        byte[] dh = own.DeriveRawSecretAgreement(peer.PublicKey);
        try
        {
            return new ReportCipher(dh, Point(sender ? own : peer), Point(sender ? peer : own), psk, id,
                [.. Encoding.ASCII.GetBytes($"FastACME/v{ReportFrame.Version(header)}/report"), .. header]);
        }
        finally { CryptographicOperations.ZeroMemory(dh); }
    }

    // RFC 9180 section 5.3 secret export.
    internal byte[] Export(ReadOnlySpan<byte> context, int length) =>
        Expand(Suite, exporter, "sec", context, length);

    internal static byte[] Point(ECDiffieHellman key)
    {
        var p = key.ExportParameters(false);
        if (p.Curve.Oid.Value != ECCurve.NamedCurves.nistP256.Oid.Value)
            throw new CryptographicException("The collector requires P-256.");
        return [4, .. p.Q.X!, .. p.Q.Y!];
    }

    internal byte[] Seal(byte[] clear, byte[] aad)
    {
        using var aead = new AesGcm(key, 16);
        var data = new byte[clear.Length + 16];
        aead.Encrypt(nonce, clear, data.AsSpan(0, clear.Length), data.AsSpan(clear.Length), aad);
        return data;
    }

    internal byte[] Open(ReadOnlySpan<byte> data, byte[] aad)
    {
        using var aead = new AesGcm(key, 16);
        var clear = new byte[data.Length - 16];
        aead.Decrypt(nonce, data[..^16], data[^16..], clear, aad);
        return clear;
    }

    internal byte[] Acknowledge(byte[] header)
    {
        // RFC 9180 section 5.3 exporter. Independent key and nonce for the two-byte reply.
        using var aead = new AesGcm(response.AsSpan(0, 16), 16);
        var reply = new byte[18];
        aead.Encrypt(response.AsSpan(16), "ok"u8, reply.AsSpan(0, 2), reply.AsSpan(2), header);
        return reply;
    }

    private static byte[] Extract(byte[] suite, byte[] salt, string label, ReadOnlySpan<byte> input)
    {
        byte[] labeled = [.. "HPKE-v1"u8, .. suite, .. Encoding.ASCII.GetBytes(label), .. input];
        try { return HKDF.Extract(HashAlgorithmName.SHA256, labeled, salt); }
        finally { CryptographicOperations.ZeroMemory(labeled); }
    }

    private static byte[] Expand(byte[] suite, byte[] secret, string label, ReadOnlySpan<byte> info, int length)
    {
        byte[] labeled = [0, (byte)length, .. "HPKE-v1"u8, .. suite, .. Encoding.ASCII.GetBytes(label), .. info];
        return HKDF.Expand(HashAlgorithmName.SHA256, secret, length, labeled);
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(key);
        CryptographicOperations.ZeroMemory(nonce);
        CryptographicOperations.ZeroMemory(response);
        CryptographicOperations.ZeroMemory(exporter);
    }
}

// Each datagram authenticates its version, client ID, transfer ID, total length,
// fragment position and bytes before the receiver allocates reassembly state.
internal static class ReportFrame
{
    internal const int Header = 40, Prefix = 42, Mac = 32, Chunk = 1100;
    internal const int Overhead = 65 + 91 + 64 + 16;
    internal const int MaxBody = 1_048_576;
    internal const int MaxReply = 65_536;

    // Returns 1 or 2 for a known marker, otherwise 0.
    internal static int Version(ReadOnlySpan<byte> header) =>
        header.Length < 4 ? 0 : header[..4].SequenceEqual("FAC1"u8) ? 1 : header[..4].SequenceEqual("FAC2"u8) ? 2 : 0;

    internal static byte[] HeaderFor(byte[] id, int length, int version = 1)
    {
        byte[] bytes = [.. version == 2 ? "FAC2"u8 : "FAC1"u8, .. id, .. RandomNumberGenerator.GetBytes(16), 0, 0, 0, 0];
        BinaryPrimitives.WriteInt32BigEndian(bytes.AsSpan(36), length);
        return bytes;
    }

    // A reply keeps the marker, client ID and transfer ID of its request and carries its own length.
    internal static byte[] ReplyHeader(ReadOnlySpan<byte> request, int length)
    {
        byte[] bytes = request[..Header].ToArray();
        BinaryPrimitives.WriteInt32BigEndian(bytes.AsSpan(36), length);
        return bytes;
    }

    internal static byte[] AdmissionKey(byte[] secret, int version = 1) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, 32, null,
            Encoding.ASCII.GetBytes($"FastACME/v{version}/fragment"));

    // A separate key per direction prevents a reply fragment from being accepted as a request.
    internal static byte[] ReplyAdmissionKey(byte[] secret) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, 32, null, "FastACME/v2/reply-fragment"u8.ToArray());

    internal static byte[] Pack(byte[] header, int index, ReadOnlySpan<byte> payload, byte[] admission)
    {
        var bytes = new byte[Prefix + payload.Length + Mac];
        header.CopyTo(bytes, 0);
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(Header), checked((ushort)index));
        payload.CopyTo(bytes.AsSpan(Prefix));
        HMACSHA256.HashData(admission, bytes.AsSpan(0, bytes.Length - Mac), bytes.AsSpan(bytes.Length - Mac));
        return bytes;
    }
}

// Version 2 reply. The collector answers an accepted request with one encrypted message,
// split into fragments that use the request framing and a reply-specific fragment key.
// The key combines the request's exported secret with a fresh ephemeral agreement, so a
// later disclosure of the collector's long-lived key does not expose recorded replies.
internal static class ReportReply
{
    private static ReadOnlySpan<byte> Label => "FastACME/v2/reply"u8;

    internal static byte[][] Seal(ReportCipher request, ReadOnlySpan<byte> requestHeader,
        ReadOnlySpan<byte> replyKey, byte[] secret, ReadOnlySpan<byte> body, ECDiffieHellman? ephemeralKey = null)
    {
        if (body.Length > ReportFrame.MaxReply - 65 - 16) throw new ArgumentException("Reply too large.");
        using var peer = P256.Import(replyKey);
        var ephemeral = ephemeralKey ?? ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        try
        {
            byte[] point = ReportCipher.Point(ephemeral);
            byte[] header = ReportFrame.ReplyHeader(requestHeader, point.Length + body.Length + 16);
            byte[] envelope = new byte[point.Length + body.Length + 16];
            point.CopyTo(envelope, 0);
            byte[] dh = ephemeral.DeriveRawSecretAgreement(peer.PublicKey);
            byte[] material = Derive(request, dh, header, point, replyKey);
            try
            {
                using var aead = new AesGcm(material.AsSpan(0, 16), 16);
                aead.Encrypt(material.AsSpan(16), body, envelope.AsSpan(65, body.Length),
                    envelope.AsSpan(65 + body.Length), header);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(dh);
                CryptographicOperations.ZeroMemory(material);
            }

            byte[] admission = ReportFrame.ReplyAdmissionKey(secret);
            var fragments = new byte[(envelope.Length + ReportFrame.Chunk - 1) / ReportFrame.Chunk][];
            for (int index = 0; index < fragments.Length; ++index)
            {
                int offset = index * ReportFrame.Chunk;
                fragments[index] = ReportFrame.Pack(header, index,
                    envelope.AsSpan(offset, Math.Min(ReportFrame.Chunk, envelope.Length - offset)), admission);
            }
            CryptographicOperations.ZeroMemory(admission);
            return fragments;
        }
        finally
        {
            if (ephemeralKey == null) ephemeral.Dispose();
        }
    }

    // The caller has reassembled the envelope from fragments whose HMAC it verified.
    internal static byte[] Open(ReportCipher request, ECDiffieHellman replyKey, ReadOnlySpan<byte> header,
        ReadOnlySpan<byte> envelope)
    {
        if (envelope.Length < 65 + 16) throw new CryptographicException();
        using var peer = P256.Import(envelope[..65]);
        byte[] dh = replyKey.DeriveRawSecretAgreement(peer.PublicKey);
        byte[] material = Derive(request, dh, header, envelope[..65], ReportCipher.Point(replyKey));
        try
        {
            using var aead = new AesGcm(material.AsSpan(0, 16), 16);
            var body = new byte[envelope.Length - 65 - 16];
            aead.Decrypt(material.AsSpan(16), envelope[65..^16], envelope[^16..], body, header);
            return body;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dh);
            CryptographicOperations.ZeroMemory(material);
        }
    }

    // 16-byte AES-128-GCM key followed by a 12-byte nonce. One message per derivation.
    private static byte[] Derive(ReportCipher request, byte[] dh, ReadOnlySpan<byte> header,
        ReadOnlySpan<byte> collectorPoint, ReadOnlySpan<byte> replyKey)
    {
        byte[] salt = request.Export(Label, 32);
        try
        {
            return HKDF.DeriveKey(HashAlgorithmName.SHA256, dh, 28, salt,
                [.. Label, .. header, .. collectorPoint, .. replyKey]);
        }
        finally { CryptographicOperations.ZeroMemory(salt); }
    }
}

// Version 2 management command. The payload is verified exactly as received.
internal static class ReportCommand
{
    internal static byte[] Sign(ECDsa key, ReadOnlySpan<byte> payload) =>
        key.SignData(Message(payload), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

    internal static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> payload, ReadOnlySpan<byte> signature)
    {
        try
        {
            using var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(publicKey, out int read);
            return read == publicKey.Length && signature.Length == 64 &&
                key.ExportParameters(false).Curve.Oid.Value == ECCurve.NamedCurves.nistP256.Oid.Value &&
                key.VerifyData(Message(payload), signature, HashAlgorithmName.SHA256,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException or NotSupportedException)
        {
            return false;
        }
    }

    private static byte[] Message(ReadOnlySpan<byte> payload) => [.. "FastACME/v2/command"u8, 0, .. payload];
}

internal static class P256
{
    private static readonly BigInteger Prime = BigInteger.Parse(
        "0FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", System.Globalization.NumberStyles.HexNumber);
    private static readonly BigInteger B = BigInteger.Parse(
        "05AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B", System.Globalization.NumberStyles.HexNumber);

    // Accepts only an uncompressed point that satisfies the curve equation.
    internal static bool OnCurve(ReadOnlySpan<byte> point)
    {
        if (point.Length != 65 || point[0] != 4) return false;
        var x = new BigInteger(point.Slice(1, 32), isUnsigned: true, isBigEndian: true);
        var y = new BigInteger(point.Slice(33, 32), isUnsigned: true, isBigEndian: true);
        if (x >= Prime || y >= Prime) return false;
        var right = (x * x * x - 3 * x + B) % Prime;
        if (right.Sign < 0) right += Prime;
        return y * y % Prime == right;
    }

    internal static ECDiffieHellman Import(ReadOnlySpan<byte> point)
    {
        if (!OnCurve(point)) throw new CryptographicException("Invalid P-256 point.");
        return ECDiffieHellman.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = point.Slice(1, 32).ToArray(), Y = point.Slice(33, 32).ToArray() }
        });
    }
}
