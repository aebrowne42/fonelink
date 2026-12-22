using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Fonelink;

/// <summary>This PC's TLS identity, plus the one phone it trusts.</summary>
sealed class Identity
{
    readonly string _phoneFile;

    public X509Certificate2 Certificate { get; }
    public byte[] Fingerprint { get; }
    public Phone? Phone { get; private set; }

    public Identity(string dir, string keyName)
    {
        Directory.CreateDirectory(dir);
        _phoneFile = Path.Combine(dir, "phone.txt");
        Certificate = LoadOrCreate(Path.Combine(dir, "pc.cer"), keyName);
        Fingerprint = SHA256.HashData(Certificate.RawData);

        if (File.Exists(_phoneFile) && File.ReadAllLines(_phoneFile) is [var hex, var name, ..])
            Phone = new Phone(Convert.FromHexString(hex), name);
    }

    public bool IsPaired(byte[] fingerprint) =>
        Phone is { } p && CryptographicOperations.FixedTimeEquals(p.Fingerprint, fingerprint);

    public void SetPhone(Phone? phone)
    {
        if (phone is null) File.Delete(_phoneFile);
        else File.WriteAllLines(_phoneFile, [Convert.ToHexString(phone.Fingerprint), phone.Name]);
        Phone = phone;
    }

    // The private key lives in the Windows key store, marked non-exportable. Only the public certificate is a file.
    static X509Certificate2 LoadOrCreate(string cerPath, string keyName)
    {
        if (File.Exists(cerPath) && CngKey.Exists(keyName))
        {
            using var pub = X509CertificateLoader.LoadCertificateFromFile(cerPath);
            using var existing = new ECDsaCng(CngKey.Open(keyName));
            return pub.CopyWithPrivateKey(existing);
        }

        using var key = new ECDsaCng(CngKey.Create(CngAlgorithm.ECDsaP256, keyName, new CngKeyCreationParameters
        {
            ExportPolicy = CngExportPolicies.None,
            KeyUsage = CngKeyUsages.Signing,
            KeyCreationOptions = CngKeyCreationOptions.OverwriteExistingKey,
        }));
        var request = new CertificateRequest("CN=fonelink", key, HashAlgorithmName.SHA256);
        var now = DateTimeOffset.UtcNow;
        var cert = request.CreateSelfSigned(now.AddDays(-1), now.AddYears(20));
        File.WriteAllBytes(cerPath, cert.RawData);
        return cert;
    }
}

sealed record Phone(byte[] Fingerprint, string Name);
