using System.Buffers.Binary;
using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using FastACME.Collector;
using FastACME.Reporting;

// Mutation fuzzing of the two untrusted inputs: datagrams and request bodies. Every input must be
// accepted or refused without an exception escaping. The seed is fixed so that a failure repeats.
internal static class FuzzTests
{
    public static void Run(string data, int iterations)
    {
        var random = new Random(9180);
        var clock = new TestClock();
        var store = new CollectorStore(data, clock);
        store.Initialize(0);
        var pairing = store.IssueKey().Split('.');
        string id = pairing[2];
        byte[] secret = SHA256.HashData(Base64Url.DecodeFromChars(pairing[3]));
        using var signing = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var row = new CertificateRow("example.org", clock.UtcNow.AddDays(30), "ECDSA P-256", "http-01");
        int seconds = 0;
        Report Snapshot(int rows) => new(id, clock.UtcNow.AddSeconds(++seconds),
            Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16)), "2.7.0", Enumerable.Repeat(row, rows).ToArray());

        // Datagrams: random bytes behind valid markers, and valid frames with mutations. Half of the
        // mutated frames are authenticated again, so that header and length checks run past the MAC.
        var receiver = new ReportListener.Receiver(store, new ListenerLimits(64, 1_000_000, TimeSpan.FromMinutes(1), 32),
            time: clock);
        var peer = new IPEndPoint(IPAddress.Loopback, 40000);
        var admission = ReportFrame.AdmissionKey(secret);
        int escaped = 0;
        for (int i = 0; i < iterations; ++i)
        {
            byte[] datagram;
            if (i % 10 == 0)
            {
                datagram = new byte[random.Next(0, 1200)];
                random.NextBytes(datagram);
                if (datagram.Length >= 20 && random.Next(2) == 0)
                {
                    "FAC1"u8.CopyTo(datagram);
                    Base64Url.DecodeFromChars(id).CopyTo(datagram, 4);
                }
            }
            else
            {
                var fragments = UdpTests.Pack(pairing, signing, Snapshot(random.Next(1, 30))).Fragments;
                datagram = Mutate(random, fragments[random.Next(fragments.Length)]);
                if (random.Next(2) == 0 && datagram.Length > ReportFrame.Prefix + ReportFrame.Mac)
                    HMACSHA256.HashData(admission, datagram.AsSpan(0, datagram.Length - ReportFrame.Mac),
                        datagram.AsSpan(datagram.Length - ReportFrame.Mac));
            }
            try
            {
                receiver.Process(datagram, peer);
            }
            catch (Exception e)
            {
                if (++escaped == 1)
                    Console.Error.WriteLine($"Datagram fuzzing: {e}");
            }
        }
        Check(escaped == 0, $"no exception from datagram handling ({escaped} escaped)");

        // Bodies: byte, token and structure mutations of valid version 1 and version 2 bodies, parsed
        // directly and passed through the store with a valid signature.
        using var replyKey = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        escaped = 0;
        for (int i = 0; i < iterations; ++i)
        {
            bool managed = i % 2 == 1;
            byte[] body = managed
                ? Protocol.Encode(new ManagedReport(2, "report", id, clock.UtcNow.AddSeconds(++seconds),
                    Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16)), "2.7.0",
                    Base64Url.EncodeToString(ReportCipher.Point(replyKey)), 0, ["renew"], null, ["http"], null, [row]))
                : JsonSerializer.SerializeToUtf8Bytes(Snapshot(2), JsonSerializerOptions.Web);
            body = random.Next(3) == 0 ? MutateJson(random, body) : Mutate(random, body);
            try
            {
                _ = Protocol.Parse(id, body);
                _ = Protocol.ParseManaged(id, body);
                _ = Protocol.ReplyKey(body);
                var signature = signing.SignData(body, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                _ = store.Handle(new SignedRequest(id, managed ? 2 : 1, signing.ExportSubjectPublicKeyInfo(), signature, body));
            }
            catch (Exception e)
            {
                if (++escaped == 1)
                    Console.Error.WriteLine($"Body fuzzing: {e}");
            }
        }
        Check(escaped == 0, $"no exception from body handling ({escaped} escaped)");
    }

    private static byte[] Mutate(Random random, byte[] input)
    {
        var bytes = new List<byte>(input);
        int count = random.Next(1, 5);
        for (int i = 0; i < count; ++i)
        {
            int position = bytes.Count == 0 ? 0 : random.Next(bytes.Count);
            switch (random.Next(5))
            {
                case 0 when bytes.Count > 0:
                    bytes[position] ^= (byte)(1 << random.Next(8));
                    break;
                case 1 when bytes.Count > 0:
                    bytes[position] = (byte)random.Next(256);
                    break;
                case 2:
                    bytes.Insert(position, (byte)random.Next(256));
                    break;
                case 3 when bytes.Count > 1:
                    bytes.RemoveRange(position, Math.Min(random.Next(1, 16), bytes.Count - position));
                    break;
                default:
                    // Overwrite a 32-bit field, such as the length or the fragment index.
                    if (bytes.Count >= position + 4)
                    {
                        var field = new byte[4];
                        BinaryPrimitives.WriteInt32BigEndian(field, random.Next(4) switch
                        {
                            0 => 0, 1 => -1, 2 => int.MaxValue, _ => random.Next()
                        });
                        for (int j = 0; j < 4; ++j) bytes[position + j] = field[j];
                    }
                    break;
            }
        }
        return [.. bytes];
    }

    private static readonly string[] Tokens =
    [
        "null", "true", "0", "-1", "1e309", "\"\"", "[]", "{}", "\"\\u0000\"", "\"\\uD800\"", "9007199254740993",
        "\"2027-01-01T00:00:00\"", "\"*.\"", "[[[[[[[]]]]]]]", "{\"a\":{\"b\":{\"c\":{}}}}", "\"" + new string('x', 300) + "\""
    ];

    // Replaces one value of the JSON text with a hostile token, or duplicates or removes a property.
    private static byte[] MutateJson(Random random, byte[] body)
    {
        string text = Encoding.UTF8.GetString(body);
        var colons = Enumerable.Range(0, text.Length).Where(i => text[i] == ':').ToList();
        if (colons.Count == 0) return body;
        int start = colons[random.Next(colons.Count)] + 1;
        int end = start;
        int depth = 0;
        bool quoted = false;
        for (; end < text.Length; ++end)
        {
            char c = text[end];
            if (quoted)
            {
                if (c == '\\') ++end;
                else if (c == '"') quoted = false;
                continue;
            }
            if (c == '"') quoted = true;
            else if (c is '{' or '[') ++depth;
            else if (c is '}' or ']') { if (depth-- == 0) break; }
            else if (c == ',' && depth == 0) break;
        }
        // The property name ends with the quote before the colon. Its opening quote precedes it.
        int open = start >= 3 ? text.LastIndexOf('"', start - 3) : -1;
        string mutated = random.Next(4) switch
        {
            0 when open >= 0 => text[..end] + "," + text[open..start] + text[start..end] + text[end..],
            1 => text[..start] + text[end..],
            _ => text[..start] + Tokens[random.Next(Tokens.Length)] + text[end..]
        };
        return Encoding.UTF8.GetBytes(mutated);
    }

    private static void Check(bool passed, string name) => Test.Check(passed, name);
}
