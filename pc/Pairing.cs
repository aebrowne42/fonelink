using System.Security.Cryptography;
using System.Text;

namespace Fonelink;

/// <summary>
/// One pairing attempt. The code shown on the PC and typed on the phone is stretched with both certificate
/// fingerprints as salt, so a proof is only valid between these two certificates. Someone sitting in the
/// middle has a different certificate, so their proofs never match, and 60 random bits can't be guessed offline.
/// </summary>
sealed class Pairing
{
    const string Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"; // no I, L, O, U
    public const int Iterations = 200_000;
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(3);

    readonly DateTime _expires = DateTime.UtcNow + Lifetime;
    int _triesLeft = 5;

    public string Code { get; } = RandomNumberGenerator.GetString(Alphabet, 12);
    public string DisplayCode => $"{Code[..4]}-{Code[4..8]}-{Code[8..]}";
    public bool Open => Volatile.Read(ref _triesLeft) > 0 && DateTime.UtcNow < _expires;

    /// <summary>Checks the phone's proof. Returns this PC's proof if it is right, otherwise null.</summary>
    public byte[]? Verify(byte[] pcFingerprint, byte[] phoneFingerprint, byte[] phoneProof)
    {
        if (!Open || Interlocked.Decrement(ref _triesLeft) < 0) return null;
        var key = DeriveKey(Code, pcFingerprint, phoneFingerprint);
        if (!CryptographicOperations.FixedTimeEquals(Proof(key, "phone"), phoneProof)) return null;
        Volatile.Write(ref _triesLeft, 0); // single use
        return Proof(key, "pc");
    }

    public static byte[] DeriveKey(string code, byte[] pcFingerprint, byte[] phoneFingerprint) =>
        Rfc2898DeriveBytes.Pbkdf2(Encoding.ASCII.GetBytes(code), (byte[])[.. pcFingerprint, .. phoneFingerprint],
            Iterations, HashAlgorithmName.SHA256, 32);

    public static byte[] Proof(byte[] key, string role) => HMACSHA256.HashData(key, Encoding.ASCII.GetBytes(role));
}
