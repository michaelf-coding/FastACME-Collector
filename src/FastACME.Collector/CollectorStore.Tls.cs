using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace FastACME.Collector;

// Dashboard auth mode and the TLS identity shared by the dashboard and the read API.
internal sealed partial class CollectorStore
{
    // The optional settings are written only when they are set, so the file stays readable by earlier
    // versions that reject unknown members.
    private sealed record Preferences(string DashboardAuth,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)] bool DashboardActions = false,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? DashboardOrigin = null);

    public const int DefaultDays = 730;
    public const int MaxDays = 825; // Apple platforms reject server certificates valid for longer.
    private const string PreferencesFile = "settings.json";
    private const int MaxNames = 32;
    private static readonly string[] LoopbackNames = ["localhost", "127.0.0.1", "::1"];
    private const string PendingModeFile = "dashboard-mode-pending";
    private const string NextCertificateFile = "dashboard-next.pfx";
    private const string PendingKeyFile = "dashboard-pending.key";
    private const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";
    private static readonly string[] Sha2Signatures =
    [
        "1.2.840.113549.1.1.10", "1.2.840.113549.1.1.11", "1.2.840.113549.1.1.12", "1.2.840.113549.1.1.13",
        "1.2.840.10045.4.3.2", "1.2.840.10045.4.3.3", "1.2.840.10045.4.3.4"
    ];
    private long nextModeRefresh;
    private bool passwordMode = true;
    private bool actionsMode;
    private string? origin;

    // "local" serves loopback clients without a password. "password" requires it on every request.
    public string DashboardAuth() => ReadPreferences().DashboardAuth;

    // Host controls are available only in password mode.
    public bool DashboardActions() => ReadPreferences() is { DashboardAuth: "password", DashboardActions: true };

    private Preferences ReadPreferences()
    {
        try
        {
            return StoredPreferences();
        }
        catch (Exception e) when (e is JsonException or IOException or UnauthorizedAccessException)
        {
            return new("password"); // Fail closed when the stored modes cannot be read: password, no actions.
        }
    }

    private Preferences StoredPreferences()
    {
        if (!files.Exists(PreferencesFile))
            return new("local");
        var preferences = JsonSerializer.Deserialize<Preferences>(files.Read(PreferencesFile), JsonSerializerOptions.Strict)
            ?? throw new JsonException();
        return preferences.DashboardAuth == "local" ? new("local", DashboardOrigin: preferences.DashboardOrigin)
            : new("password", preferences is { DashboardAuth: "password", DashboardActions: true }, preferences.DashboardOrigin);
    }

    // The settings that a change starts from. Saving over a file that cannot be read would lose the others.
    private Preferences PreferencesToChange()
    {
        try
        {
            return StoredPreferences();
        }
        catch (JsonException)
        {
            throw new CollectorException("Invalid dashboard settings. Restore state/settings.json from backup, or delete it " +
                "and set the access mode, dashboard actions and dashboard address again.");
        }
    }

    // Re-read at most once per second so a mode change reaches a running server.
    public bool PasswordMode => Modes().Password;

    // Stored dashboard actions setting, with the same refresh interval as the access mode.
    public bool ActionsMode => Modes().Actions;

    // The address that passkeys belong to, such as https://collector.example.net:9443, or null.
    public string? Origin => Modes().Origin;

    // True while nobody has chosen an access mode, neither with a command nor with the setup.
    public bool ModeUndecided => !files.Exists(PreferencesFile) || files.Exists(PendingModeFile);

    // Earlier versions reject unknown settings and an existing local mode may be intentional.
    // Mark only new settings created before the first mode choice. Callers hold the state lock.
    private void WritePreferences(Preferences preferences, bool choseMode = false)
    {
        if (!choseMode && !files.Exists(PreferencesFile))
            files.Write(PendingModeFile, []);
        files.Write(PreferencesFile, JsonSerializer.SerializeToUtf8Bytes(preferences));
        RefreshModes();
        if (choseMode)
            files.Delete(PendingModeFile);
    }

    // Reads the stored mode again at the next request instead of within a second.
    public void RefreshModes()
    {
        lock (cacheLock) nextModeRefresh = 0;
    }

    private (bool Password, bool Actions, string? Origin) Modes()
    {
        lock (cacheLock)
        {
            if (Stopwatch.GetTimestamp() >= nextModeRefresh)
            {
                nextModeRefresh = Stopwatch.GetTimestamp() + Stopwatch.Frequency;
                var preferences = ReadPreferences();
                passwordMode = preferences.DashboardAuth == "password";
                actionsMode = passwordMode && preferences.DashboardActions;
                origin = preferences.DashboardOrigin;
            }
            return (passwordMode, actionsMode, origin);
        }
    }

    public void SetDashboardAuth(string mode)
    {
        ReadIdentity();
        using var guard = files.Lock();
        if (mode == "password" && !Accounts.HasAdministrator())
            throw new CollectorException("Run setup to create the first administrator before selecting password mode.");
        var current = PreferencesToChange();
        if (mode == "local" && current.DashboardActions)
            throw new CollectorException("Dashboard actions need password mode. Run dashboard-actions off first.");
        WritePreferences(current with { DashboardAuth = mode }, choseMode: true);
    }

    // Turns on password mode and dashboard actions for a collector without an administrator and returns
    // the link that creates the account. Otherwise only turns on password mode and returns the address.
    public (string Address, string? User) SetUpDashboard()
    {
        ReadIdentity();
        PreferencesToChange(); // Fail before creating a setup link.
        string address = DashboardLaunch.Resolve(Origin, DashboardAddress() ?? DefaultDashboardAddress);
        if (!Accounts.NeedsSetup())
        {
            SetDashboardAuth("password");
            return (address + "/", null);
        }
        var (user, key) = Accounts.NewSetupLink();
        SetDashboardAuth("password");
        SetDashboardActions(true);
        return ($"{address}{DashboardSite.SetupLinkPath}?key={key}", user);
    }

    // Lets administrators pair, label and revoke hosts and queue or cancel commands in the dashboard.
    public void SetDashboardActions(bool enabled)
    {
        ReadIdentity();
        using var guard = files.Lock();
        var current = PreferencesToChange();
        if (enabled && (current.DashboardAuth != "password" || !Accounts.HasAdministrator()))
            throw new CollectorException(
                "Dashboard actions need password mode and an administrator. Run setup first.");
        WritePreferences(current with { DashboardActions = enabled });
    }

    // Sets or clears the address that passkeys belong to. Returns the stored form of the address.
    public string? SetDashboardOrigin(string? address)
    {
        string? normal = DashboardLaunch.NormalizeOrigin(address);
        if (address != null && normal == null)
            throw new CollectorException("Use an address such as https://collector.example.net:9443, with a host " +
                "name and without a path. Passkeys do not work with IP addresses.");
        ReadIdentity();
        using var guard = files.Lock();
        WritePreferences(PreferencesToChange() with { DashboardOrigin = normal });
        return normal;
    }

    // Modification time and size of the active identity file. A change triggers a reload.
    public (DateTime Modified, long Length) CertificateStamp() => files.Stamp(CertificateFile);

    // Leaf certificate with its private key first, then the intermediates sent to clients.
    public X509Certificate2Collection LoadIdentity() => LoadIdentity(files.Read(CertificateFile));

    // On Windows, the leaf is bound to a named key that is created once per certificate.
    private X509Certificate2Collection LoadIdentity(byte[] pfx)
    {
        files.Check();
        var loaded = X509CertificateLoader.LoadPkcs12Collection(pfx, null, OperatingSystem.IsWindows()
            ? X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.Exportable : X509KeyStorageFlags.EphemeralKeySet);
        var ordered = new X509Certificate2Collection();
        foreach (var certificate in loaded.Where(c => c.HasPrivateKey).Take(1)) ordered.Add(certificate);
        if (ordered.Count != 1)
        {
            foreach (var certificate in loaded) certificate.Dispose();
            throw new CryptographicException("The TLS identity has no private key.");
        }
        foreach (var certificate in loaded)
            if (!ReferenceEquals(certificate, ordered[0])) ordered.Add(certificate);
        if (OperatingSystem.IsWindows())
        {
            var ephemeral = ordered[0];
            try
            {
                ordered[0] = WindowsKeys.Persist(ephemeral);
            }
            catch
            {
                foreach (var certificate in ordered) certificate.Dispose();
                throw;
            }
            ephemeral.Dispose();
        }
        return ordered;
    }

    private const string WindowsKeysFile = "tls-keys.json";
    private static readonly TimeSpan KeyRetention = TimeSpan.FromDays(1);

    // Callers hold the state lock. Records the key names of the active and staged identities and of
    // candidates, and deletes named keys that no identity has used for a day. Running processes
    // switch to a new identity within a second, so a day leaves ample time.
    private void TrackWindowsKeys(params byte[]?[] candidates)
    {
        if (!OperatingSystem.IsWindows())
            return;
        try
        {
            var record = files.Exists(WindowsKeysFile)
                ? JsonSerializer.Deserialize<Dictionary<string, DateTimeOffset?>>(files.Read(WindowsKeysFile)) ?? []
                : new Dictionary<string, DateTimeOffset?>();
            var keep = new HashSet<string>();
            foreach (var pfx in new[] { files.Read(CertificateFile),
                files.Exists(NextCertificateFile) ? files.Read(NextCertificateFile) : null })
                if (KeyName(pfx) is { } name) keep.Add(name);
            foreach (var pfx in candidates)
                if (KeyName(pfx) is { } name) record.TryAdd(name, null);
            foreach (var name in keep)
                record[name] = null;
            var now = time.GetUtcNow();
            foreach (var name in record.Keys.Where(name => !keep.Contains(name)).ToList())
            {
                if (record[name] is not { } superseded)
                    record[name] = now;
                else if (now - superseded > KeyRetention)
                {
                    WindowsKeys.Delete(name);
                    record.Remove(name);
                }
            }
            files.Write(WindowsKeysFile, JsonSerializer.SerializeToUtf8Bytes(record));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException)
        {
            // Bookkeeping only. The next certificate change retries.
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static string? KeyName(byte[]? pfx)
    {
        if (pfx == null)
            return null;
        try
        {
            var loaded = X509CertificateLoader.LoadPkcs12Collection(pfx, null, X509KeyStorageFlags.EphemeralKeySet);
            try
            {
                return loaded.FirstOrDefault(c => c.HasPrivateKey) is { } leaf ? WindowsKeys.Name(leaf) : null;
            }
            finally
            {
                foreach (var certificate in loaded) certificate.Dispose();
            }
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    // Public certificates of the active identity, or of the staged one.
    public string CertificateChainPem(bool staged = false)
    {
        if (staged && !files.Exists(NextCertificateFile))
            throw new CollectorException("No staged certificate. Use --stage first.");
        var identity = LoadIdentity(files.Read(staged ? NextCertificateFile : CertificateFile));
        try
        {
            return string.Join(Environment.NewLine, identity.Select(c => c.ExportCertificatePem()));
        }
        finally
        {
            foreach (var certificate in identity) certificate.Dispose();
        }
    }

    // Fingerprint, expiry and names of the active certificate, and of a staged one if present.
    public string CertificateStatus() => CertificateStatus(files.Read(CertificateFile),
        files.Exists(NextCertificateFile) ? files.Read(NextCertificateFile) : null);

    private string CertificateStatus(byte[] active, byte[]? staged = null, bool includePending = true)
    {
        var text = new StringBuilder();
        Append(text, "Dashboard certificate", active);
        if (staged != null)
            Append(text, "Staged certificate", staged);
        if (includePending && files.Exists(PendingKeyFile))
            text.AppendLine("A signing request is pending. Install its certificate with import-cert --cert FILE.");
        return text.ToString();
    }

    private void Append(StringBuilder text, string label, byte[] pfx)
    {
        var identity = LoadIdentity(pfx);
        try
        {
            var leaf = identity[0];
            int days = (int)Math.Floor((leaf.NotAfter.ToUniversalTime() - time.GetUtcNow().UtcDateTime).TotalDays);
            text.AppendLine($"{label} SHA256: {leaf.GetCertHashString(HashAlgorithmName.SHA256)}")
                .AppendLine($"{label} expires: {leaf.NotAfter.ToUniversalTime():yyyy-MM-dd} " +
                    (days < 0 ? "(expired)" : $"({days} days)"))
                .AppendLine($"{label} names: {string.Join(", ", Names(leaf))}")
                .AppendLine($"{label} issuer: " +
                    (leaf.SubjectName.RawData.AsSpan().SequenceEqual(leaf.IssuerName.RawData) ? "self-signed" : leaf.Issuer));
        }
        finally
        {
            foreach (var certificate in identity) certificate.Dispose();
        }
    }

    private static List<string> Names(X509Certificate2 certificate)
    {
        var names = new List<string>();
        foreach (var extension in certificate.Extensions.OfType<X509SubjectAlternativeNameExtension>())
        {
            names.AddRange(extension.EnumerateDnsNames());
            names.AddRange(extension.EnumerateIPAddresses().Select(address => address.ToString()));
        }
        return names;
    }

    // Replaces the TLS identity with a new self-signed certificate. Reporter pairings are unaffected.
    // Without names, the extra names of the current certificate are kept.
    public string RenewCertificate(int days, string[]? names, bool stage)
    {
        ReadIdentity();
        using var guard = files.Lock();
        bool inherited = names == null;
        if (names == null)
        {
            using var current = X509CertificateLoader.LoadPkcs12(files.Read(CertificateFile), null,
                X509KeyStorageFlags.EphemeralKeySet);
            names = Names(current).ToArray();
        }
        byte[] identity = SelfSigned(time.GetUtcNow(), days, names, inherited);
        TrackWindowsKeys(identity);
        return InstallCertificate(identity, stage);
    }

    // Prepare the status before committing. Once the rename succeeds, a locked obsolete file
    // must not report a failed switch or prevent the operator from seeing the new fingerprint.
    private string InstallCertificate(byte[] identity, bool stage, bool pending = false)
    {
        string status = stage
            ? CertificateStatus(files.Read(CertificateFile), identity, includePending: !pending)
            : CertificateStatus(identity, includePending: !pending);
        files.Write(stage ? NextCertificateFile : CertificateFile, identity);
        if (!stage && !TryDelete(NextCertificateFile))
            status += "Warning: The previous staged certificate could not be removed. " +
                "Replace it with --stage before using --activate." + Environment.NewLine;
        if (pending && !TryDelete(PendingKeyFile))
            status += "Warning: The pending key could not be removed. " +
                "Run new-csr before requesting another certificate." + Environment.NewLine;
        TrackWindowsKeys();
        return status;

        bool TryDelete(string file)
        {
            try { files.Delete(file); return true; }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return false; }
        }
    }

    public string ActivateCertificate()
    {
        ReadIdentity();
        using var guard = files.Lock();
        if (!files.Exists(NextCertificateFile))
            throw new CollectorException("No staged certificate. Use --stage first.");
        TrackWindowsKeys();
        byte[] staged = files.Read(NextCertificateFile);
        string status;
        try
        {
            string? warning = CheckIdentity(staged, time.GetUtcNow());
            status = CertificateStatus(staged) +
                (warning == null ? "" : warning + Environment.NewLine);
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException)
        {
            throw new CollectorException("The staged certificate or private key could not be read.");
        }
        files.Replace(NextCertificateFile, CertificateFile);
        TrackWindowsKeys();
        return status;
    }

    private static byte[] SelfSigned(DateTimeOffset now, int days, string[] names, bool inherited = false)
    {
        if (days is < 1 or > MaxDays)
            throw new CollectorException($"Certificate validity must be between 1 and {MaxDays} days.");
        X509Extension alternatives;
        try
        {
            alternatives = AlternativeNames([.. LoopbackNames, .. names], MaxNames + LoopbackNames.Length).Build();
        }
        catch (CollectorException e) when (inherited)
        {
            throw new CollectorException($"Cannot keep the current certificate names. {e.Message}{Environment.NewLine}" +
                "Run renew-cert --name HOST and repeat --name for each DNS name or IP address to keep.");
        }
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection
        {
            new(ServerAuthentication)
        }, false));
        request.CertificateExtensions.Add(alternatives);
        // Allow for clock skew where the total validity can still fit within MaxDays.
        var start = days == MaxDays ? now : now - Protocol.ClockSkew;
        using var certificate = request.CreateSelfSigned(start, now.AddDays(days));
        return certificate.Export(X509ContentType.Pfx);
    }

    private static SubjectAlternativeNameBuilder AlternativeNames(IEnumerable<string> names, int limit = MaxNames)
    {
        var builder = new SubjectAlternativeNameBuilder();
        var distinct = names.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if (distinct.Length > limit)
            throw new CollectorException($"Provide at most {MaxNames} names.");
        foreach (string name in distinct)
        {
            if (IPAddress.TryParse(name, out var address))
                builder.AddIpAddress(address);
            else if (name.Length <= 253 && Uri.CheckHostName(name) == UriHostNameType.Dns)
                builder.AddDnsName(name);
            else
                throw new CollectorException($"Invalid certificate name: {name}");
        }
        return builder;
    }

    // Creates a key that stays in the state directory and returns a signing request for it.
    public string CreateSigningRequest(string[] names)
    {
        ReadIdentity();
        if (names.Length == 0)
            throw new CollectorException("Provide at least one --name.");
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={names[0]}", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(AlternativeNames(names).Build());
        string pem = request.CreateSigningRequestPem();
        using var guard = files.Lock();
        files.Write(PendingKeyFile, Encoding.ASCII.GetBytes(key.ExportPkcs8PrivateKeyPem()));
        return pem;
    }

    // Validates a certificate chain and private key, then makes them the TLS identity.
    // keyPem null selects the key created by CreateSigningRequest.
    public string ImportCertificate(string? chainPem, string? keyPem, byte[]? pfx, Func<string>? passphrase, bool stage)
    {
        ReadIdentity();
        bool pending = pfx == null && keyPem == null;
        var candidate = new X509Certificate2Collection();

        void Load(string? key, Func<string>? prompt)
        {
            try
            {
                if (pfx != null)
                {
                    var loaded = LoadPkcs12(pfx, prompt);
                    candidate.AddRange(loaded);
                    var leaf = loaded.FirstOrDefault(c => c.HasPrivateKey) ??
                        throw new CollectorException("The PFX file has no private key.");
                    candidate.Remove(leaf);
                    candidate.Insert(0, leaf);
                }
                else
                {
                    candidate.ImportFromPem(chainPem);
                    if (candidate.Count == 0)
                        throw new CollectorException("The certificate file holds no PEM certificate.");
                    var leaf = WithPrivateKey(candidate[0], key!, prompt);
                    candidate[0].Dispose();
                    candidate[0] = leaf;
                }
            }
            catch (Exception e) when (e is CryptographicException or ArgumentException)
            {
                throw new CollectorException("The certificate or private key could not be read, or they do not match.");
            }
        }

        try
        {
            // A passphrase prompt must never block reporting. Only the collector's own
            // unencrypted pending key needs to be selected and consumed under the lock.
            if (!pending)
                Load(keyPem, passphrase);
            using var guard = files.Lock();
            if (pending)
            {
                if (!files.Exists(PendingKeyFile))
                    throw new CollectorException("Provide --key or --pfx, or create a signing request with new-csr first.");
                Load(Encoding.ASCII.GetString(files.Read(PendingKeyFile)), null);
            }

            TrackWindowsKeys();
            var now = time.GetUtcNow();
            if (pfx != null)
                Sort(candidate);
            string? warning = Validate(candidate, now);
            byte[] identity = candidate.Export(X509ContentType.Pfx)!;
            CheckIdentity(identity);
            return InstallCertificate(identity, stage, pending) + (warning == null ? "" : warning + Environment.NewLine);
        }
        finally
        {
            foreach (var certificate in candidate) certificate.Dispose();
        }
    }

    private static X509Certificate2Collection LoadPkcs12(byte[] pfx, Func<string>? passphrase)
    {
        var flags = X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet;
        try
        {
            return X509CertificateLoader.LoadPkcs12Collection(pfx, null, flags);
        }
        catch (CryptographicException) when (passphrase != null)
        {
            return X509CertificateLoader.LoadPkcs12Collection(pfx, passphrase(), flags);
        }
    }

    private static X509Certificate2 WithPrivateKey(X509Certificate2 leaf, string pem, Func<string>? passphrase)
    {
        bool encrypted = pem.Contains("ENCRYPTED", StringComparison.Ordinal);
        if (encrypted && passphrase == null)
            throw new CollectorException("The private key is encrypted and no passphrase was provided.");
        using var ecdsaPublic = leaf.GetECDsaPublicKey();
        if (ecdsaPublic != null)
        {
            using var key = ECDsa.Create();
            if (encrypted) key.ImportFromEncryptedPem(pem, passphrase!()); else key.ImportFromPem(pem);
            return leaf.CopyWithPrivateKey(key);
        }
        using var rsa = RSA.Create();
        if (encrypted) rsa.ImportFromEncryptedPem(pem, passphrase!()); else rsa.ImportFromPem(pem);
        return leaf.CopyWithPrivateKey(rsa);
    }

    // Returns a warning for the operator, or null. Throws when a check fails.
    private static string? Validate(X509Certificate2Collection candidate, DateTimeOffset now)
    {
        if (candidate.Count > 8)
            throw new CollectorException("Provide the leaf certificate and at most 7 intermediates.");
        var leaf = candidate[0];
        if (!leaf.HasPrivateKey)
            throw new CollectorException("The leaf certificate has no matching private key.");
        using (var ecdsa = leaf.GetECDsaPublicKey())
        using (var rsa = leaf.GetRSAPublicKey())
        {
            string? curve = ecdsa?.ExportParameters(false).Curve.Oid.Value;
            bool accepted = rsa is { KeySize: >= 2048 } || (ecdsa != null &&
                (curve == ECCurve.NamedCurves.nistP256.Oid.Value || curve == ECCurve.NamedCurves.nistP384.Oid.Value));
            if (!accepted)
                throw new CollectorException("Use an ECDSA P-256 or P-384 key, or an RSA key of at least 2048 bits.");
        }
        if (candidate.Any(c => !Sha2Signatures.Contains(c.SignatureAlgorithm.Value)))
            throw new CollectorException("Every certificate must be signed with SHA-256, SHA-384 or SHA-512.");
        // Some chain engines omit time errors on a self-signed issuer.
        if (candidate.Any(c => now < c.NotBefore.ToUniversalTime() || now >= c.NotAfter.ToUniversalTime()))
            throw new CollectorException("Every certificate in the chain must be valid at the current time.");
        if (leaf.Extensions.OfType<X509BasicConstraintsExtension>().Any(b => b.CertificateAuthority))
            throw new CollectorException("The leaf certificate is a CA certificate.");
        var usages = leaf.Extensions.OfType<X509EnhancedKeyUsageExtension>().ToArray();
        if (usages.Length > 0 && !usages.Any(u => u.EnhancedKeyUsages.Cast<Oid>().Any(o => o.Value == ServerAuthentication)))
            throw new CollectorException("The leaf certificate does not allow server authentication.");
        var names = Names(leaf);
        if (names.Count == 0)
            throw new CollectorException("The leaf certificate has no subject alternative name.");

        // Each provided certificate must be the verified issuer of the one before it.
        if (!candidate.Zip(candidate.Skip(1)).All(pair => IsNext(pair.First, pair.Second)) ||
            !Enumerable.Range(1, candidate.Count - 1).All(i => MayIssue(candidate, i)) || !Acceptable(candidate, now))
            throw new CollectorException(
                "The chain is not valid. Provide the leaf first, then each issuing certificate in order, all currently valid.");

        var warnings = new List<string>();
        if (TimeSpan.FromDays(30).Within(leaf.NotAfter.ToUniversalTime(), now, leaf.Lifetime()))
            warnings.Add("Warning: the certificate expires within 30 days.");
        if (!names.Contains("localhost", StringComparer.OrdinalIgnoreCase))
            warnings.Add("Warning: the certificate does not cover localhost. Loopback access will show a name mismatch.");
        return warnings.Count == 0 ? null : string.Join(Environment.NewLine, warnings);
    }

    // Checks the constraints of a provided issuer. The platform check below cannot replace this,
    // because the platform may build a path that leaves the certificate out.
    private static bool MayIssue(X509Certificate2Collection candidate, int index)
    {
        var issuer = candidate[index];
        var constraints = issuer.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault();
        var usage = issuer.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
        // Self-issued certificates do not count toward the path length (RFC 5280, section 4.2.1.9).
        int intermediates = candidate.Skip(1).Take(index - 1).Count(c => !SelfIssued(c));
        // Older self-signed roots may have no basic constraints.
        return (constraints?.CertificateAuthority ?? SelfIssued(issuer)) &&
            (constraints is not { HasPathLengthConstraint: true } || intermediates <= constraints.PathLengthConstraint) &&
            (usage == null || usage.KeyUsages.HasFlag(X509KeyUsageFlags.KeyCertSign));
    }

    // Lets the platform check the remaining constraints along the path. The platform may build another
    // valid path than the one provided, for example when its stores hold a root that the file contains as
    // a cross-signed certificate, so only the provided certificates count. Trust is not checked: the
    // system roots are left out, which keeps the result the same on every host.
    private static bool Acceptable(X509Certificate2Collection candidate, DateTimeOffset now)
    {
        const X509ChainStatusFlags tolerated = X509ChainStatusFlags.UntrustedRoot | X509ChainStatusFlags.PartialChain;
        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.VerificationTime = now.UtcDateTime;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.ExtraStore.AddRange(candidate);
        chain.Build(candidate[0]);
        return chain.ChainElements.Count > 0 && !chain.ChainElements
            .Where(e => candidate.Any(c => c.RawData.AsSpan().SequenceEqual(e.Certificate.RawData)))
            .Any(e => e.ChainElementStatus.Any(s => (s.Status & ~tolerated) != 0));
    }

    // A self-signed certificate ends the path.
    private static bool IsNext(X509Certificate2 certificate, X509Certificate2 issuer) =>
        !SelfIssued(certificate) && CertificateSignature.IssuedBy(certificate, issuer);

    private static bool SelfIssued(X509Certificate2 certificate) =>
        certificate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData);

    // PKCS#12 files define no order, so issuers are sorted from the leaf upward.
    // Certificates outside the path stay at the end and fail validation.
    private static void Sort(X509Certificate2Collection candidate)
    {
        for (int next = 1; next < candidate.Count; ++next)
        {
            // A cross-signed root goes before the self-signed root of the same name.
            var issuer = candidate.Skip(next).Where(c => IsNext(candidate[next - 1], c)).OrderBy(SelfIssued).FirstOrDefault();
            if (issuer == null)
                break;
            candidate.Remove(issuer);
            candidate.Insert(next, issuer);
        }
    }

    // Imports have just passed validation. Staged identities must pass it again at activation.
    // Callers hold the state lock.
    private string? CheckIdentity(byte[] pfx, DateTimeOffset? revalidateAt = null)
    {
        TrackWindowsKeys(pfx);
        var identity = LoadIdentity(pfx);
        try
        {
            string? warning = null;
            if (revalidateAt is { } now)
            {
                Sort(identity);
                warning = Validate(identity, now);
            }
            Handshake(identity);
            return warning;
        }
        finally
        {
            foreach (var certificate in identity) certificate.Dispose();
        }
    }

    // Completes a TLS handshake on loopback with the identity exactly as a server would load it.
    private static void Handshake(X509Certificate2Collection identity)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        try
        {
            listener.Start();
            byte[] expected = identity[0].RawData;
            var intermediates = new X509Certificate2Collection();
            intermediates.AddRange(identity.Skip(1).ToArray());
            var context = SslStreamCertificateContext.Create(identity[0], intermediates, offline: true);
            var serving = Task.Run(async () =>
            {
                using var socket = await listener.AcceptTcpClientAsync();
                await using var stream = new SslStream(socket.GetStream());
                await stream.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificateContext = context,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
                });
            });
            using var client = new TcpClient { ReceiveTimeout = 10_000, SendTimeout = 10_000 };
            client.Connect((IPEndPoint)listener.LocalEndpoint);
            using var secure = new SslStream(client.GetStream(), false,
                (_, certificate, _, _) => certificate != null && certificate.GetRawCertData().AsSpan().SequenceEqual(expected));
            secure.AuthenticateAsClient(new SslClientAuthenticationOptions
            {
                TargetHost = "localhost",
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
            });
            if (!serving.Wait(TimeSpan.FromSeconds(10)))
                throw new AuthenticationException();
        }
        catch (Exception e) when (e is AuthenticationException or IOException or SocketException or
            CryptographicException or AggregateException)
        {
            throw new CollectorException("A TLS handshake with this certificate and key failed. Nothing was changed.");
        }
        finally
        {
            listener.Stop();
        }
    }
}

// Serves the current TLS identity to both listeners and reloads it when the file changes.
internal sealed class CertificateSource : IDisposable
{
    private readonly CollectorStore store;
    private readonly Action<string>? log;
    private readonly TimeProvider time;
    private readonly object gate = new();
    private X509Certificate2Collection identity;
    private SslStreamCertificateContext context;
    private (DateTime Modified, long Length) stamp;
    private (DateTime Modified, long Length)? invalid;
    private (DateTime Modified, long Length)? warned;
    private long nextCheck;

    public CertificateSource(CollectorStore store, Action<string>? log = null, TimeProvider? clock = null)
    {
        this.store = store;
        this.log = log;
        time = clock ?? TimeProvider.System;
        stamp = store.CertificateStamp();
        identity = store.LoadIdentity();
        context = Context(identity);
    }

    public X509Certificate2 Leaf => Current().TargetCertificate;

    // Connections and scheduled expiry checks share the same one-second reload interval.
    public SslStreamCertificateContext Current()
    {
        lock (gate)
        {
            long now = time.GetTimestamp();
            if (now < nextCheck)
                return context;
            nextCheck = now + time.TimestampFrequency;
            var current = default((DateTime Modified, long Length));
            try
            {
                current = store.CertificateStamp();
                if (current == stamp || current == invalid)
                    return context;
                var loaded = store.LoadIdentity();
                var replaced = identity;
                (identity, context, stamp) = (loaded, Context(loaded), current);
                invalid = warned = null;
                log?.Invoke($"TLS certificate reloaded. SHA256 {loaded[0].GetCertHashString(HashAlgorithmName.SHA256)}.");
                // Handshakes in progress may still use the previous certificate.
                _ = Task.Delay(TimeSpan.FromMinutes(1)).ContinueWith(_ =>
                {
                    foreach (var certificate in replaced) certificate.Dispose();
                }, TaskScheduler.Default);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException or
                CollectorException)
            {
                // Retry transient file access failures on the next check. A malformed
                // identity needs a file change. Warn once per version in either case.
                if (e is CryptographicException or CollectorException)
                    invalid = current;
                if (current != warned)
                {
                    warned = current;
                    log?.Invoke($"TLS certificate reload failed ({e.GetType().Name}). The previous certificate stays active.");
                }
            }
            return context;
        }
    }

    private static SslStreamCertificateContext Context(X509Certificate2Collection identity)
    {
        var intermediates = new X509Certificate2Collection();
        intermediates.AddRange(identity.Skip(1).ToArray());
        return SslStreamCertificateContext.Create(identity[0], intermediates, offline: true);
    }

    public void Dispose()
    {
        lock (gate)
            foreach (var certificate in identity) certificate.Dispose();
    }
}
