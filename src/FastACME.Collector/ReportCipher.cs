// FastACME reporting protocol v1. Keep identical in FastACME and FastACME-Collector.
using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace FastACME.Reporting;

// RFC 9180, section 5.1, mode_psk. Exactly one message per ephemeral key.
// DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-128-GCM. See RFC 9180 A.3.2.
internal sealed class ReportCipher : IDisposable
{
    private readonly byte[] key;
    private readonly byte[] nonce;
    private readonly byte[] response;

    internal ReportCipher(ReadOnlySpan<byte> agreement, byte[] enc, byte[] recipient, byte[] psk,
        byte[] pskId, byte[] info)
    {
        byte[] kem = [.. "KEM"u8, 0, 16];
        byte[] suite = [.. "HPKE"u8, 0, 16, 0, 1, 0, 1];
        var prk = Extract(kem, [], "eae_prk", agreement);
        var shared = Expand(kem, prk, "shared_secret", [.. enc, .. recipient], 32);
        byte[] context = [1, .. Extract(suite, [], "psk_id_hash", pskId), .. Extract(suite, [], "info_hash", info)];
        byte[] secret = Extract(suite, shared, "secret", psk);
        byte[] exporter = Expand(suite, secret, "exp", context, 32);
        try
        {
            key = Expand(suite, secret, "key", context, 16);
            nonce = Expand(suite, secret, "base_nonce", context, 12);
            response = Expand(suite, exporter, "sec", "FastACME/v1/ack"u8, 28);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(prk);
            CryptographicOperations.ZeroMemory(shared);
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(exporter);
        }
    }

    internal static ReportCipher Create(ECDiffieHellman own, ECDiffieHellman peer, bool sender,
        byte[] psk, byte[] id, byte[] header)
    {
        byte[] dh = own.DeriveRawSecretAgreement(peer.PublicKey);
        try
        {
            return new ReportCipher(dh, Point(sender ? own : peer), Point(sender ? peer : own),
                psk, id, [.. "FastACME/v1/report"u8, .. header]);
        }
        finally { CryptographicOperations.ZeroMemory(dh); }
    }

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
    }
}

// Each datagram authenticates its version, client ID, transfer ID, total length,
// fragment position and bytes before the receiver allocates reassembly state.
internal static class ReportFrame
{
    internal const int Header = 40, Prefix = 42, Mac = 32, Chunk = 1100;
    internal const int Overhead = 65 + 91 + 64 + 16;
    internal const int MaxBody = 1_048_576;
    internal static byte[] HeaderFor(byte[] id, int length)
    {
        byte[] bytes = [.. "FAC1"u8, .. id, .. RandomNumberGenerator.GetBytes(16), 0, 0, 0, 0];
        BinaryPrimitives.WriteInt32BigEndian(bytes.AsSpan(36), length);
        return bytes;
    }

    internal static byte[] AdmissionKey(byte[] secret) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, 32, null, "FastACME/v1/fragment"u8.ToArray());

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
