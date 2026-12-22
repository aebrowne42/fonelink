// Runs the real server on loopback and attacks it. No test framework: dotnet run --project pc-tests
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Fonelink;

int failed = 0;
void Check(string what, bool ok) { Console.WriteLine($"{(ok ? "ok  " : "FAIL")} {what}"); if (!ok) failed++; }

const string KeyName = "fonelink-test";
const int Port = 47699;
var root = Path.Combine(Path.GetTempPath(), "fonelink-test-" + Guid.NewGuid().ToString("N"));
var identity = new Identity(root, KeyName);
var inbox = new Inbox(Path.Combine(root, "received"));
var server = new Server(identity, inbox, IPAddress.Loopback, Port);
try
{
    // File names
    foreach (var (input, expected) in new[]
    {
        ("photo.jpg", "photo.jpg"), (@"..\..\Startup\evil.exe", "evil.exe"), ("../../etc/x", "x"), (@"C:\Windows\a.dll", "a.dll"),
        ("a.txt:stream", "a.txt_stream"), ("CON", "_CON"), ("nul.txt", "_nul.txt"), ("COM1.log", "_COM1.log"), ("..", "file"), ("", "file"),
        ("dir/", "file"), ("x.exe. . ", "x.exe"), ("photo\u202Egpj.exe", "photogpj.exe"), ("a\0b\n.txt", "a_b_.txt"), ("café 📷.png", "café 📷.png"),
    }) Check($"name {input.ReplaceLineEndings("?").Replace('\0', '?')}", Inbox.CleanName(input) == expected);
    Check("name length limited", Inbox.CleanName(new string('a', 900) + ".jpg").Length == 124);

    Check("private key can't be exported", Throws(() => identity.Certificate.GetECDsaPrivateKey()!.ExportPkcs8PrivateKey()));
    Check("identity survives a restart", new Identity(root, KeyName).Fingerprint.SequenceEqual(identity.Fingerprint));
    foreach (var (ip, local) in new[] { ("192.168.1.5", true), ("10.1.1.1", true), ("172.20.0.1", true), ("172.32.0.1", false), ("8.8.8.8", false) })
        Check($"{ip} local={local}", Server.IsLocal(new IPEndPoint(IPAddress.Parse(ip), 1)) == local);

    using var phone = NewCert();
    using var stranger = NewCert();

    // Pairing
    Check("nobody gets in before pairing", !await CanConnect(phone));
    var code = server.OpenPairing().Code;
    Check("pairing window doesn't allow sending", !await Send(phone, "early.txt", [1]));
    Check("wrong code refused", await Pair(phone, "000000000000", identity.Fingerprint) is null);
    Check("proof made for another PC certificate refused", await Pair(phone, code, SHA256.HashData(stranger.RawData)) is null);
    Check("right code pairs", await Pair(phone, code, identity.Fingerprint) == true);
    await Until(() => server.Phone is not null);
    Check("phone saved", server.Phone?.Name == "Test phone");
    Check("window closed after use", server.Pairing is null);
    Check("stranger refused", !await CanConnect(stranger));
    Check("no client certificate refused", !await CanConnect(null));
    Check("TLS 1.2 refused", !await CanConnect(phone, SslProtocols.Tls12));

    // Phone to PC
    var data = RandomNumberGenerator.GetBytes(3_000_001);
    Check("send accepted", await Send(phone, @"..\..\pic.jpg", data));
    var saved = Path.Combine(inbox.Folder, "pic.jpg");
    Check("content identical, inside the folder", File.ReadAllBytes(saved).SequenceEqual(data));
    Check("marked as downloaded", File.ReadAllText(saved + ":Zone.Identifier").Contains("ZoneId=3"));
    Check("second send accepted", await Send(phone, "pic.jpg", [9]));
    Check("existing file not overwritten", File.ReadAllBytes(saved).SequenceEqual(data) && File.Exists(Path.Combine(inbox.Folder, "pic (2).jpg")));
    Check("empty file", await Send(phone, "empty.txt", []));
    Check("impossible size refused", !await Send(phone, "huge.bin", [1], claimedSize: long.MaxValue));
    await using (var c = await Connect(phone))
    {
        await c.Channel.WriteByteAsync(2);
        await c.Channel.WriteStringAsync("cut.bin");
        await c.Channel.WriteSizeAsync(100);
        await c.Channel.WriteAsync(new byte[] { 0, 0, 0, 50, 1, 2, 3 });
    }
    await using (var c = await Connect(phone))
    {
        await c.Channel.WriteByteAsync(2);
        await c.Channel.WriteStringAsync("bad.bin");
        await c.Channel.WriteSizeAsync(100);
        await c.Channel.WriteAsync(new byte[] { 0x7F, 0xFF, 0xFF, 0xFF });
        Check("oversized chunk refused", await ThrowsAsync(() => c.Channel.ReadByteAsync()));
    }
    await Until(() => Directory.GetFiles(inbox.Folder).Length == 3);
    Check("interrupted files leave nothing behind", Directory.GetFiles(inbox.Folder).Length == 3);

    // PC to phone
    var outgoing = Path.Combine(root, "out.bin");
    File.WriteAllBytes(outgoing, data);
    server.Queue([outgoing]);
    await using (var c = await Connect(phone)) await Fetch(c.Channel, ack: 0);
    await Task.Delay(300);
    Check("unconfirmed file stays queued", server.Outbox.Length == 1);
    await using (var stale = await Connect(phone))
    await using (var c = await Connect(phone))
    {
        var (name, got) = await Fetch(c.Channel, ack: 1);
        Check("fetch content identical", name == "out.bin" && got.SequenceEqual(data));
        await Until(() => server.Outbox.Length == 0);
        Check("confirmed file leaves the queue", server.Outbox.Length == 0);

        await stale.Channel.WriteByteAsync(3); // now waiting
        await Task.Delay(300);
        await c.Channel.WriteByteAsync(3);
        Check("newest connection takes over", await ThrowsAsync(() => stale.Channel.ReadByteAsync()));
        server.Queue([outgoing]);
        Check("waiting phone gets a new file", await c.Channel.ReadByteAsync() == 1);
    }

    // Discovery
    using (var udp = new UdpClient())
    {
        await udp.SendAsync("fonelink?"u8.ToArray(), new IPEndPoint(IPAddress.Loopback, Port));
        Check("discovery answers", (await udp.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(3))).Buffer.AsSpan().SequenceEqual("fonelink!"u8));
    }

    // Guessing and unpairing
    code = server.OpenPairing().Code;
    for (int i = 0; i < 5; i++) await Pair(stranger, "000000000000", identity.Fingerprint);
    Check("window closes after 5 wrong codes", server.Pairing is null && !await CanConnect(stranger));
    await using (var c = await Connect(phone))
    {
        server.Unpair();
        Check("unpairing drops live connections", await ThrowsAsync(() => c.Channel.ReadByteAsync()));
    }
    Check("unpaired phone refused", !await CanConnect(phone));
    Check("unpairing clears the queue", server.Outbox.Length == 0);

    // Known answer, also checked by hand against the Android side by pairing for real
    Check("proof is bound to both certificates", !Pairing.DeriveKey("A", new byte[32], [1]).SequenceEqual(Pairing.DeriveKey("A", new byte[32], [2])));
}
finally
{
    server.Dispose();
    CngKey.Open(KeyName).Delete();
    await Task.Delay(200);
    Directory.Delete(root, true);
}
Console.WriteLine(failed == 0 ? "All passed" : $"{failed} FAILED");
return failed;

static X509Certificate2 NewCert()
{
    using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    using var cert = new CertificateRequest("CN=test", key, HashAlgorithmName.SHA256)
        .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    return X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pfx), null); // Windows TLS can't use in-memory keys
}

static async Task<Conn> Connect(X509Certificate2? cert, SslProtocols protocol = SslProtocols.Tls13)
{
    var tcp = new TcpClient();
    await tcp.ConnectAsync(IPAddress.Loopback, Port);
    var tls = new SslStream(tcp.GetStream());
    var conn = new Conn(tcp, tls, new Channel(tls, CancellationToken.None));
    try
    {
        await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "fonelink",
            EnabledSslProtocols = protocol,
            RemoteCertificateValidationCallback = (_, _, _, _) => true,
            LocalCertificateSelectionCallback = (_, _, _, _, _) => cert!,
        });
        if (await conn.Channel.ReadByteAsync() != 1) throw new IOException("bad version");
        return conn;
    }
    catch { await conn.DisposeAsync(); throw; }
}

static async Task<bool> CanConnect(X509Certificate2? cert, SslProtocols protocol = SslProtocols.Tls13)
{
    try { await using var c = await Connect(cert, protocol); return true; }
    catch (Exception e) when (e is IOException or AuthenticationException) { return false; }
}

static async Task<bool?> Pair(X509Certificate2 cert, string code, byte[] pcFingerprint)
{
    await using var c = await Connect(cert);
    var key = Pairing.DeriveKey(code, pcFingerprint, SHA256.HashData(cert.RawData));
    await c.Channel.WriteByteAsync(1);
    await c.Channel.WriteAsync(Pairing.Proof(key, "phone"));
    await c.Channel.WriteStringAsync("Test\n phone");
    if (await c.Channel.ReadByteAsync() != 1) return null;
    var ok = (await c.Channel.ReadAsync(32)).SequenceEqual(Pairing.Proof(key, "pc"));
    await c.Channel.ReadStringAsync(200);
    await c.Channel.WriteByteAsync(1);
    return ok;
}

static async Task<bool> Send(X509Certificate2 cert, string name, byte[] data, long? claimedSize = null)
{
    try
    {
        await using var c = await Connect(cert);
        await c.Channel.WriteByteAsync(2);
        await c.Channel.WriteStringAsync(name);
        await c.Channel.WriteSizeAsync(claimedSize ?? data.Length);
        await c.Channel.WriteBodyAsync(new MemoryStream(data), _ => { });
        return await c.Channel.ReadByteAsync() == 1;
    }
    catch (IOException) { return false; }
}

static async Task<(string, byte[])> Fetch(Channel channel, byte ack)
{
    await channel.WriteByteAsync(3);
    if (await channel.ReadByteAsync() != 1) throw new IOException("nothing offered");
    var name = await channel.ReadStringAsync(1024);
    await channel.ReadSizeAsync();
    var body = new MemoryStream();
    await channel.ReadBodyAsync(body, _ => { });
    await channel.WriteByteAsync(ack);
    return (name, body.ToArray());
}

static bool Throws(Action action) { try { action(); return false; } catch (CryptographicException) { return true; } }
static async Task<bool> ThrowsAsync(Func<Task> action) { try { await action(); return false; } catch (IOException) { return true; } }
static async Task Until(Func<bool> condition) { for (int i = 0; i < 50 && !condition(); i++) await Task.Delay(100); }

sealed record Conn(TcpClient Tcp, SslStream Tls, Channel Channel) : IAsyncDisposable
{
    public async ValueTask DisposeAsync() { await Tls.DisposeAsync(); Tcp.Dispose(); }
}
