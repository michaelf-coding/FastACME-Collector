using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using FastACME.Collector;
using Microsoft.AspNetCore.Builder;

internal sealed record Answer(HttpStatusCode Status, string Body, string? Location, HttpResponseMessage Response);

// A browser stand-in for the dashboard: it keeps cookies, does not follow redirects and sends forms
// with the headers that browsers add.
internal sealed class DashboardBrowser : IDisposable
{
    public const string Password = "violet-kettle-orbit-47";

    private readonly HttpClient http;

    // The host names the dashboard in the URL and the certificate check. The connection always goes to
    // the loopback listener, from the given source address.
    public DashboardBrowser(WebApplication app, X509Certificate2? certificate = null, string? host = null, IPAddress? source = null)
    {
        var listener = new Uri(app.Urls.Single());
        Origin = host == null ? listener.GetLeftPart(UriPartial.Authority) : $"https://{host}:{listener.Port}";
        var handler = new SocketsHttpHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            CookieContainer = Cookies,
            SslOptions = { RemoteCertificateValidationCallback = (_, server, _, _) => certificate?.Equals(server) != false },
            ConnectCallback = async (_, token) =>
            {
                var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                if (source != null)
                    socket.Bind(new IPEndPoint(source, 0));
                await socket.ConnectAsync(IPAddress.Loopback, listener.Port, token);
                return new NetworkStream(socket, ownsSocket: true);
            }
        };
        http = new HttpClient(handler) { BaseAddress = new Uri(Origin) };
    }

    public string Origin { get; }

    public CookieContainer Cookies { get; } = new();

    public HttpRequestHeaders Headers => http.DefaultRequestHeaders;

    public string? Cookie(string name) => Cookies.GetCookies(new Uri(Origin))[name]?.Value;

    public Task<Answer> Get(string path) => Send(new(HttpMethod.Get, path));

    public async Task<Answer> Send(HttpRequestMessage request)
    {
        var response = await http.SendAsync(request);
        return new(response.StatusCode, await response.Content.ReadAsStringAsync(),
            response.Headers.Location?.OriginalString, response);
    }

    // Sends a form. An empty origin stands for the origin of the dashboard, and null leaves a header out.
    public Task<Answer> Post(string path, Dictionary<string, string> fields, string? from = "", string? site = "same-origin",
        string type = "application/x-www-form-urlencoded")
    {
        var request = new HttpRequestMessage(HttpMethod.Post, path)
        {
            Content = new ByteArrayContent(Encoding.UTF8.GetBytes(string.Join('&', fields.Select(field =>
                $"{Uri.EscapeDataString(field.Key)}={Uri.EscapeDataString(field.Value)}"))))
        };
        request.Content.Headers.ContentType = MediaTypeHeaderValue.Parse(type);
        // The server closes a connection whose request body it did not read.
        request.Headers.ConnectionClose = true;
        if (from != null)
            request.Headers.TryAddWithoutValidation("Origin", from.Length == 0 ? Origin : from);
        if (site != null)
            request.Headers.TryAddWithoutValidation("Sec-Fetch-Site", site);
        return Send(request);
    }

    // The form token of a page.
    public async Task<string> Token(string page) => Field((await Get(page)).Body, "csrf");

    public static string Field(string html, string name) =>
        WebUtility.HtmlDecode(Regex.Match(html, $"name={name} value=\"([^\"]*)\"").Groups[1].Value);

    // Opens a page and sends one of its forms with the token of the page.
    public async Task<Answer> Submit(string page, string action, params (string Name, string Value)[] fields)
    {
        var form = new Dictionary<string, string> { ["csrf"] = await Token(page) };
        foreach (var (name, value) in fields)
            form[name] = value;
        return await Post(action, form);
    }

    public Task<Answer> SignIn(string name, string password, string next = "/") => Submit("/login", "/login",
        ("username", name), ("password", password), ("next", next));

    // The first sign-in of an account: a new password, an authenticator app and recovery codes.
    public async Task<(byte[] Secret, string[] Recovery)> SetUp(string name, string setupPassword, TimeProvider? clock = null,
        string password = Password)
    {
        await SignIn(name, setupPassword);
        await Submit("/setup/password", "/setup/password", ("new-password", password), ("repeat-password", password));
        byte[] secret = Secret((await Get("/setup/app")).Body);
        await Submit("/setup/app", "/setup/app",
            ("code", OneTimeCode.Generate(secret, (clock ?? TimeProvider.System).GetUtcNow())));
        string[] recovery = RecoveryCodes((await Get("/setup/recovery")).Body);
        var done = await Submit("/setup/recovery", "/setup/recovery", ("saved", "yes"));
        Test.Check(done is { Status: HttpStatusCode.SeeOther, Location: "/?done=welcome" }, $"first sign-in of {name}");
        return (secret, recovery);
    }

    // The secret that the setup page shows for typing.
    public static byte[] Secret(string html)
    {
        string text = Regex.Replace(Regex.Match(html, @"class=secret>([A-Z2-7 ]+)<").Groups[1].Value, " ", "");
        var bytes = new List<byte>();
        int buffer = 0, bits = 0;
        foreach (char c in text)
        {
            buffer = (buffer << 5 | "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".IndexOf(c)) & 0xFFFF;
            if ((bits += 5) < 8)
                continue;
            bits -= 8;
            bytes.Add((byte)(buffer >> bits));
        }
        return [.. bytes];
    }

    public static string[] RecoveryCodes(string html) =>
        [.. Regex.Matches(html, "[2-9A-Z]{4}-[2-9A-Z]{4}-[2-9A-Z]{4}").Select(match => match.Value).Distinct()];

    public void Dispose() => http.Dispose();
}
