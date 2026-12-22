using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Fonelink;

/// <summary>
/// The only thing that listens. The phone always connects to the PC, over TLS 1.3 with certificates on both sides.
/// A certificate that isn't the paired phone's is refused during the handshake, unless a pairing window is open.
/// </summary>
sealed class Server : IDisposable
{
    public const int DefaultPort = 47653;
    const byte Version = 1, OpPair = 1, OpSend = 2, OpFetch = 3;
    static readonly TimeSpan FetchWait = TimeSpan.FromSeconds(20);

    readonly Identity _identity;
    readonly Inbox _inbox;
    readonly TcpListener _listener;
    readonly UdpClient _discovery;
    readonly CancellationTokenSource _stop = new();
    readonly SemaphoreSlim _connections = new(8);
    readonly SemaphoreSlim _fetching = new(1);
    readonly List<string> _outbox = [];
    CancellationTokenSource _session = new(); // cancelled when the paired phone changes
    CancellationTokenSource? _fetch;
    Pairing? _pairing;

    public event Action? Changed;
    public event Action<string>? Status;

    public Server(Identity identity, Inbox inbox, IPAddress bind, int port = DefaultPort)
    {
        _identity = identity;
        _inbox = inbox;
        _listener = new TcpListener(bind, port) { ExclusiveAddressUse = true };
        _listener.Start();
        _discovery = new UdpClient(new IPEndPoint(bind, port));
        _ = AcceptLoopAsync();
        _ = DiscoveryLoopAsync();
    }

    public Phone? Phone => _identity.Phone;
    public Pairing? Pairing => _pairing is { Open: true } p ? p : null;
    public string[] Outbox { get { lock (_outbox) return [.. _outbox]; } }

    public Pairing OpenPairing()
    {
        _pairing = new Pairing();
        Changed?.Invoke();
        return _pairing;
    }

    public void ClosePairing()
    {
        _pairing = null;
        Changed?.Invoke();
    }

    public void Unpair() => SetPhone(null);

    public void Queue(IEnumerable<string> files)
    {
        lock (_outbox) _outbox.AddRange(files.Where(f => File.Exists(f) && !_outbox.Contains(f)));
        Changed?.Invoke();
    }

    public void Unqueue(string file)
    {
        lock (_outbox) _outbox.Remove(file);
        Changed?.Invoke();
    }

    void SetPhone(Phone? phone)
    {
        _identity.SetPhone(phone);
        lock (_outbox) _outbox.Clear(); // files queued for one phone must never reach another
        Interlocked.Exchange(ref _session, new()).Cancel();
        Changed?.Invoke();
    }

    async Task AcceptLoopAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            try
            {
                var client = await _listener.AcceptTcpClientAsync(_stop.Token);
                if (IsLocal(client.Client.RemoteEndPoint) && _connections.Wait(0)) _ = ServeAsync(client);
                else client.Dispose();
            }
            catch (SocketException) { }
            catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException) { return; }
        }
    }

    // Lets the phone find this PC after its IP address changes. The reply isn't trusted for anything:
    // whoever answers still has to prove ownership of the paired certificate.
    async Task DiscoveryLoopAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            try
            {
                var packet = await _discovery.ReceiveAsync(_stop.Token);
                if (IsLocal(packet.RemoteEndPoint) && packet.Buffer.AsSpan().SequenceEqual("fonelink?"u8))
                    await _discovery.SendAsync("fonelink!"u8.ToArray(), packet.RemoteEndPoint, _stop.Token);
            }
            catch (SocketException) { }
            catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException) { return; }
        }
    }

    async Task ServeAsync(TcpClient client)
    {
        try
        {
            using (client)
            using (var stop = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token, _session.Token))
            {
                client.NoDelay = true;
                await using var tls = new SslStream(client.GetStream());
                using (var handshake = CancellationTokenSource.CreateLinkedTokenSource(stop.Token))
                {
                    handshake.CancelAfter(TimeSpan.FromSeconds(10));
                    await tls.AuthenticateAsServerAsync(TlsOptions(), handshake.Token);
                }
                var peer = SHA256.HashData(tls.RemoteCertificate!.GetRawCertData());
                var channel = new Channel(tls, stop.Token);
                await channel.WriteByteAsync(Version);

                while (true)
                {
                    var op = await channel.ReadByteAsync();
                    if (op == OpPair && Pairing is { } pairing)
                    {
                        await PairAsync(channel, pairing, peer);
                        return;
                    }
                    if (!_identity.IsPaired(peer)) return;
                    if (op == OpSend) await ReceiveFileAsync(channel);
                    else if (op == OpFetch) await OfferFileAsync(channel, stop.Token);
                    else return;
                }
            }
        }
        catch (Exception e) when (e is IOException or SocketException or AuthenticationException
            or OperationCanceledException or InvalidDataException or ObjectDisposedException or UnauthorizedAccessException)
        {
            // The connection is over. Anything half-received has been deleted; anything unsent is still queued.
        }
        finally { _connections.Release(); }
    }

    SslServerAuthenticationOptions TlsOptions() => new()
    {
        ServerCertificate = _identity.Certificate,
        ClientCertificateRequired = true,
        EnabledSslProtocols = SslProtocols.Tls13,
        AllowTlsResume = false, // check the certificate every time
        // A stranger's certificate must not be able to make this PC fetch URLs while it is being checked.
        CertificateChainPolicy = new X509ChainPolicy
        {
            DisableCertificateDownloads = true,
            RevocationMode = X509RevocationMode.NoCheck,
        },
        // Self-signed by design, so CA errors don't matter. The exact certificate is what counts.
        RemoteCertificateValidationCallback = (_, cert, _, _) => cert is not null
            && (Pairing is not null || _identity.IsPaired(SHA256.HashData(cert.GetRawCertData()))),
    };

    async Task PairAsync(Channel channel, Pairing pairing, byte[] peer)
    {
        var proof = await channel.ReadAsync(32);
        var name = new string([.. (await channel.ReadStringAsync(200)).Where(c => !char.IsControl(c)).Take(40)]);
        if (pairing.Verify(_identity.Fingerprint, peer, proof) is not { } answer)
        {
            Status?.Invoke("A phone tried to pair with the wrong code.");
            Changed?.Invoke();
            await channel.WriteByteAsync(0);
            return;
        }
        await channel.WriteByteAsync(1);
        await channel.WriteAsync(answer);
        await channel.WriteStringAsync(Environment.MachineName);
        await channel.ReadByteAsync(); // the phone has checked our proof and saved this PC
        SetPhone(new Phone(peer, name));
        Status?.Invoke($"Paired with {name}.");
    }

    async Task ReceiveFileAsync(Channel channel)
    {
        var name = await channel.ReadStringAsync(1024);
        var size = await channel.ReadSizeAsync();
        var shown = Inbox.CleanName(name);
        try
        {
            var path = await _inbox.SaveAsync(name, size, file => channel.ReadBodyAsync(file, Progress("Receiving", shown, size)));
            await channel.WriteByteAsync(1);
            Status?.Invoke($"Received {Path.GetFileName(path)}");
        }
        catch (Exception e)
        {
            Status?.Invoke($"Didn't receive {shown}: {Reason(e)}");
            throw;
        }
    }

    // The phone waits here for a file. If it reconnects, the newest connection takes over from a stale one.
    async Task OfferFileAsync(Channel channel, CancellationToken stop)
    {
        using var mine = CancellationTokenSource.CreateLinkedTokenSource(stop);
        try { Interlocked.Exchange(ref _fetch, mine)?.Cancel(); } catch (ObjectDisposedException) { }
        await _fetching.WaitAsync(mine.Token);
        try
        {
            var giveUp = DateTime.UtcNow + FetchWait;
            string? path;
            while ((path = Outbox.FirstOrDefault()) is null && DateTime.UtcNow < giveUp)
                await Task.Delay(250, mine.Token);

            if (path is null) { await channel.WriteByteAsync(0); return; }

            FileStream file;
            try { file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                Unqueue(path); // moved, deleted or locked since it was added
                Status?.Invoke($"Couldn't open {Path.GetFileName(path)}. Removed it from the list.");
                await channel.WriteByteAsync(0);
                return;
            }

            var name = Path.GetFileName(path);
            await using (file)
            {
                try
                {
                    await channel.WriteByteAsync(1);
                    await channel.WriteStringAsync(name);
                    await channel.WriteSizeAsync(file.Length);
                    await channel.WriteBodyAsync(file, Progress("Sending", name, file.Length));
                    if (await channel.ReadByteAsync() != 1) throw new IOException("the phone couldn't save it");
                }
                catch (Exception e)
                {
                    Status?.Invoke($"Didn't send {name}: {Reason(e)}. It is still in the list.");
                    throw;
                }
            }
            Unqueue(path);
            Status?.Invoke($"Sent {name}");
        }
        finally
        {
            Interlocked.CompareExchange(ref _fetch, null, mine);
            _fetching.Release();
        }
    }

    Action<long> Progress(string verb, string name, long size)
    {
        long next = 0;
        return done =>
        {
            if (Environment.TickCount64 < next) return;
            next = Environment.TickCount64 + 200;
            Status?.Invoke(size > 0 ? $"{verb} {name} ({Math.Min(100, done * 100 / size)}%)" : $"{verb} {name}");
        };
    }

    static string Reason(Exception e) => e is IOException and not EndOfStreamException && e.InnerException is null
        ? e.Message.TrimEnd('.') : "the connection dropped";

    /// <summary>Private, link-local and loopback IPv4 addresses. Anything else is dropped before TLS starts.</summary>
    public static bool IsLocal(EndPoint? endpoint)
    {
        if (endpoint is not IPEndPoint { AddressFamily: AddressFamily.InterNetwork } ip) return false;
        var b = ip.Address.GetAddressBytes();
        return b[0] is 10 or 127 || (b[0] == 172 && b[1] is >= 16 and < 32) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254);
    }

    public void Dispose()
    {
        _stop.Cancel();
        _listener.Dispose();
        _discovery.Dispose();
    }
}
