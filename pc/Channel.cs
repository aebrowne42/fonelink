using System.Buffers.Binary;
using System.Text;

namespace Fonelink;

/// <summary>Length-prefixed reads and writes with a size limit and a timeout on every one. Integers are big-endian.</summary>
sealed class Channel(Stream stream, CancellationToken stop)
{
    public const int MaxChunk = 64 * 1024;
    static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    public async Task<byte[]> ReadAsync(int count)
    {
        var buffer = new byte[count];
        await ReadAsync(buffer);
        return buffer;
    }

    async Task ReadAsync(Memory<byte> buffer)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(stop);
        cts.CancelAfter(Timeout);
        await stream.ReadExactlyAsync(buffer, cts.Token);
    }

    public async Task WriteAsync(ReadOnlyMemory<byte> data)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(stop);
        cts.CancelAfter(Timeout);
        await stream.WriteAsync(data, cts.Token);
    }

    public async Task<byte> ReadByteAsync() => (await ReadAsync(1))[0];
    public Task WriteByteAsync(byte value) => WriteAsync(new[] { value });

    public async Task<string> ReadStringAsync(int maxBytes)
    {
        int length = BinaryPrimitives.ReadUInt16BigEndian(await ReadAsync(2));
        if (length > maxBytes) throw new InvalidDataException("String too long");
        return Encoding.UTF8.GetString(await ReadAsync(length));
    }

    public async Task WriteStringAsync(string value)
    {
        var bytes = Encoding.UTF8.GetBytes(value);
        var length = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(length, checked((ushort)bytes.Length));
        await WriteAsync((byte[])[.. length, .. bytes]);
    }

    /// <summary>The size is for progress and the free space check only. It is -1 when the sender doesn't know it.</summary>
    public async Task<long> ReadSizeAsync() => BinaryPrimitives.ReadInt64BigEndian(await ReadAsync(8));

    public async Task WriteSizeAsync(long value)
    {
        var bytes = new byte[8];
        BinaryPrimitives.WriteInt64BigEndian(bytes, value);
        await WriteAsync(bytes);
    }

    // A body is a run of chunks ended by an empty one, so a dropped connection can't pass for a complete file.
    public async Task ReadBodyAsync(Stream destination, Action<long> progress)
    {
        var buffer = new byte[MaxChunk];
        var header = new byte[4];
        for (long total = 0; ;)
        {
            await ReadAsync(header);
            int length = BinaryPrimitives.ReadInt32BigEndian(header);
            if (length == 0) return;
            if (length is < 0 or > MaxChunk) throw new InvalidDataException("Bad chunk length");
            await ReadAsync(buffer.AsMemory(0, length));
            await destination.WriteAsync(buffer.AsMemory(0, length), stop);
            progress(total += length);
        }
    }

    public async Task WriteBodyAsync(Stream source, Action<long> progress)
    {
        var buffer = new byte[4 + MaxChunk];
        for (long total = 0; ;)
        {
            int length = await source.ReadAsync(buffer.AsMemory(4), stop);
            BinaryPrimitives.WriteInt32BigEndian(buffer, length);
            await WriteAsync(buffer.AsMemory(0, 4 + length));
            if (length == 0) return;
            progress(total += length);
        }
    }
}
