using System.Runtime.Versioning;
using System.Security.Cryptography;
using FastACME.Collector;

// The harness runs sections serially. Each CLI child gets its own scope in its own process.
[SupportedOSPlatform("windows")]
internal sealed class FixtureKeys : IDisposable
{
    private const string Marker = "FastACME.Collector.Tests.Owner";
    private readonly byte[] owner = Guid.NewGuid().ToByteArray();
    private readonly HashSet<string> names = [];
    private readonly Func<CngAlgorithm, string, CngKeyCreationParameters, CngKey> previous = WindowsKeys.CreateNamedKey;
    public int Created { get; private set; }

    public FixtureKeys() => WindowsKeys.CreateNamedKey = Create;

    private CngKey Create(CngAlgorithm algorithm, string name, CngKeyCreationParameters parameters)
    {
        // Claim only a successful, exclusive creation. A name alone is never proof of ownership.
        parameters.KeyCreationOptions = CngKeyCreationOptions.None;
        parameters.Parameters.Add(new CngProperty(Marker, owner, CngPropertyOptions.CustomProperty | CngPropertyOptions.Persist));
        var key = CngKey.Create(algorithm, name, parameters);
        try
        {
            using var persisted = CngKey.Open(name);
            CheckOwner(persisted);
            lock (names)
            {
                names.Add(name);
                ++Created;
            }
            return key;
        }
        catch
        {
            using (key) key.Delete(); // Still holding the exclusive creation handle.
            throw;
        }
    }

    private void CheckOwner(CngKey key)
    {
        var marker = key.GetProperty(Marker, CngPropertyOptions.CustomProperty).GetValue();
        if (!owner.AsSpan().SequenceEqual(marker))
            throw new InvalidOperationException("Fixture key ownership could not be verified.");
    }

    public void Dispose()
    {
        WindowsKeys.CreateNamedKey = previous;
        List<Exception> errors = [];
        foreach (string name in names)
        {
            try
            {
                if (!CngKey.Exists(name)) continue; // The retention test removes superseded keys.
                using var key = CngKey.Open(name);
                CheckOwner(key);
                key.Delete();
                if (CngKey.Exists(name))
                    throw new InvalidOperationException("Fixture key survived cleanup.");
            }
            catch (Exception e)
            {
                errors.Add(e);
            }
        }
        if (errors.Count != 0) throw new AggregateException("TLS fixture cleanup failed.", errors);
    }
}
