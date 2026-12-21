using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Identity;

namespace FastACME.Collector;

// Where passkeys work: the relying party ID they belong to and the only origin that may use them.
internal sealed record PasskeySite(string Domain, string Origin);

// Passkey registration and sign-in through the WebAuthn implementation of ASP.NET Core.
internal sealed class PasskeyService(AccountStore accounts, TimeProvider time)
{
    public static readonly TimeSpan ChallengeLifetime = TimeSpan.FromMinutes(5);
    private const int Es256 = -7;
    private const int Rs256 = -257;

    // Seals the state of a sign-in that has no session yet. A new process makes earlier challenges invalid.
    private readonly byte[] sealKey = RandomNumberGenerator.GetBytes(32);
    private readonly object gate = new();
    private readonly Dictionary<string, DateTimeOffset> used = new(StringComparer.Ordinal);

    // Passkeys need the configured origin. Without one, only a browser on this host can use them.
    public static PasskeySite? Site(string? configured, HttpRequest request)
    {
        string origin = $"https://{request.Host.Value}";
        if (configured != null)
            return string.Equals(origin, configured, StringComparison.OrdinalIgnoreCase)
                ? new(new Uri(configured).Host, configured) : null;
        return request.Host.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase)
            ? new("localhost", origin.ToLowerInvariant()) : null;
    }

    // Options for a new passkey, and the state that Register needs.
    public async Task<(string Options, string State)> CreationOptions(PasskeySite site, Account account, HttpContext context)
    {
        var result = await Handler(site).MakeCreationOptionsAsync(
            new() { Id = account.Id, Name = account.Name, DisplayName = account.Name }, context);
        return (result.CreationOptionsJson, result.AttestationState!);
    }

    // Verifies a new passkey for the account. Returns null when the browser's answer is not valid.
    public async Task<Passkey?> Register(PasskeySite site, Account account, string state, string credential, string name,
        HttpContext context)
    {
        try
        {
            var result = await Handler(site).PerformAttestationAsync(new()
            {
                HttpContext = context, AttestationState = state, CredentialJson = credential
            });
            return result.Succeeded && result.UserEntity.Id == account.Id && result.Passkey is { IsUserVerified: true } info
                ? new(info.CredentialId, info.PublicKey, info.SignCount, info.Transports ?? [], info.IsBackupEligible,
                    info.IsBackedUp, name, time.GetUtcNow())
                : null;
        }
        catch (Exception e) when (Malformed(e))
        {
            return null;
        }
    }

    // Options for signing in. With an account, only its passkeys are offered.
    public async Task<(string Options, string State)> RequestOptions(PasskeySite site, Account? account, HttpContext context)
    {
        var result = await Handler(site).MakeRequestOptionsAsync(account, context);
        return (result.RequestOptionsJson, result.AssertionState!);
    }

    // Verifies a passkey and returns its account and the updated passkey, or null when it is not valid.
    public async Task<(Account Account, UserPasskeyInfo Passkey)?> Verify(PasskeySite site, string state, string credential,
        HttpContext context)
    {
        try
        {
            var result = await Handler(site).PerformAssertionAsync(new()
            {
                HttpContext = context, AssertionState = state, CredentialJson = credential
            });
            return result is { Succeeded: true, Passkey.IsUserVerified: true } ? (result.User, result.Passkey) : null;
        }
        catch (Exception e) when (Malformed(e))
        {
            return null;
        }
    }

    // The credential ID that a refused answer names, so the browser can stop offering an unknown passkey.
    public string? UnknownCredential(string credential)
    {
        try
        {
            using var document = JsonDocument.Parse(credential);
            return document.RootElement.ValueKind == JsonValueKind.Object &&
                document.RootElement.TryGetProperty("id", out var id) && id.ValueKind == JsonValueKind.String &&
                id.GetString() is { Length: > 0 and <= 1400 } text && Base64Url.IsValid(text) &&
                accounts.FindByPasskey(Base64Url.DecodeFromChars(text)) == null ? text : null;
        }
        catch (Exception e) when (Malformed(e))
        {
            return null;
        }
    }

    // Protects the state while the browser holds it. It is valid once, for a short time and only
    // together with the cookie of the sign-in page.
    public string Seal(string state, string cookie)
    {
        string content = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(
            $"{(time.GetUtcNow() + ChallengeLifetime).ToUnixTimeSeconds()}\n{state}"));
        return $"{content}.{Mac(content, cookie)}";
    }

    public string? Open(string sealedState, string cookie)
    {
        int dot = sealedState.IndexOf('.');
        if (dot < 0 || !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(sealedState[(dot + 1)..]),
                Encoding.ASCII.GetBytes(Mac(sealedState[..dot], cookie))))
            return null;
        string[] parts = Encoding.UTF8.GetString(Base64Url.DecodeFromChars(sealedState.AsSpan(0, dot))).Split('\n', 2);
        var expires = DateTimeOffset.FromUnixTimeSeconds(long.Parse(parts[0]));
        var now = time.GetUtcNow();
        lock (gate)
        {
            foreach (var (key, _) in used.Where(pair => pair.Value < now).ToList())
                used.Remove(key);
            return expires > now && !used.ContainsKey(sealedState) ? parts[1] : null;
        }
    }

    // Marks a sealed state as used. Returns false when another request used it first.
    public bool Spend(string sealedState)
    {
        lock (gate) return used.TryAdd(sealedState, time.GetUtcNow() + ChallengeLifetime);
    }

    private string Mac(string content, string cookie) => Base64Url.EncodeToString(
        HMACSHA256.HashData(sealKey, Encoding.UTF8.GetBytes($"passkey\n{cookie}\n{content}")));

    // Input that is not a well-formed WebAuthn answer.
    private static bool Malformed(Exception e) => e is JsonException or FormatException or ArgumentException
        or CryptographicException or InvalidOperationException or OverflowException or PasskeyException;

    private PasskeyHandler<Account> Handler(PasskeySite site) => new(
        new UserManager<Account>(new Users(accounts), null!, null!, null!, null!, null!, null!, null!, null!),
        Microsoft.Extensions.Options.Options.Create(new IdentityPasskeyOptions
        {
            ServerDomain = site.Domain,
            AuthenticatorTimeout = ChallengeLifetime,
            UserVerificationRequirement = "required",
            ResidentKeyRequirement = "required",
            AttestationConveyancePreference = "none",
            IsAllowedAlgorithm = algorithm => algorithm is Es256 or Rs256,
            ValidateOrigin = origin => ValueTask.FromResult(!origin.CrossOrigin && origin.TopOrigin == null &&
                string.Equals(origin.Origin, site.Origin, StringComparison.OrdinalIgnoreCase))
        }));

    // The account lookups that the passkey handler needs. Changes go through AccountStore instead.
    private sealed class Users(AccountStore accounts) : IUserPasskeyStore<Account>
    {
        public Task<Account?> FindByIdAsync(string userId, CancellationToken cancellationToken) =>
            Task.FromResult(accounts.FindById(userId));

        public Task<Account?> FindByNameAsync(string normalizedUserName, CancellationToken cancellationToken) =>
            Task.FromResult(accounts.Find(normalizedUserName));

        public Task<Account?> FindByPasskeyIdAsync(byte[] credentialId, CancellationToken cancellationToken) =>
            Task.FromResult(accounts.FindByPasskey(credentialId));

        public Task<string> GetUserIdAsync(Account user, CancellationToken cancellationToken) => Task.FromResult(user.Id);

        public Task<string?> GetUserNameAsync(Account user, CancellationToken cancellationToken) =>
            Task.FromResult<string?>(user.Name);

        public Task<string?> GetNormalizedUserNameAsync(Account user, CancellationToken cancellationToken) =>
            Task.FromResult<string?>(user.Name);

        public Task<IList<UserPasskeyInfo>> GetPasskeysAsync(Account user, CancellationToken cancellationToken) =>
            Task.FromResult<IList<UserPasskeyInfo>>([.. user.Passkeys.Select(Info)]);

        public Task<UserPasskeyInfo?> FindPasskeyAsync(Account user, byte[] credentialId, CancellationToken cancellationToken) =>
            Task.FromResult(user.Passkeys.Where(passkey => passkey.Id.AsSpan().SequenceEqual(credentialId))
                .Select(Info).FirstOrDefault());

        // Only verified passkeys are stored. The attestation is not kept, because none is requested.
        private static UserPasskeyInfo Info(Passkey passkey) => new(passkey.Id, passkey.PublicKey, passkey.AddedAt,
            passkey.SignCount, passkey.Transports, true, passkey.Synced, passkey.BackedUp, [], []);

        public Task SetUserNameAsync(Account user, string? userName, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task SetNormalizedUserNameAsync(Account user, string? normalizedName, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task<IdentityResult> CreateAsync(Account user, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task<IdentityResult> UpdateAsync(Account user, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task<IdentityResult> DeleteAsync(Account user, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task AddOrUpdatePasskeyAsync(Account user, UserPasskeyInfo passkey, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task RemovePasskeyAsync(Account user, byte[] credentialId, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public void Dispose()
        {
        }
    }
}
