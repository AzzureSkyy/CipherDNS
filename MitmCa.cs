using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace CipherDNS;

/// <summary>
/// Session-only local certificate authority used to decrypt HTTPS for header scrubbing.
/// The CA private key exists only in memory (it is never written to disk), the CA lives for one connection session,
/// and its public certificate is trusted in the per-user store only and removed on disconnect or on the next launch
/// after a crash. A leftover public certificate without its key is harmless.
/// Windows' TLS stack cannot use memory-only keys, so the short-lived key behind the per-site certificates is a
/// temporary named key in the user's key store; it is deleted on disconnect and on crash recovery.
/// </summary>
static class MitmCa
{
    public const string NamePrefix = "CipherDNS Session CA";
    const string KeyPrefix = "CipherDNS-";

    public sealed class Authority : IDisposable
    {
        readonly X509Certificate2 root;
        readonly ECDsa leafKey;
        readonly ConcurrentDictionary<string, X509Certificate2> cache = new(StringComparer.OrdinalIgnoreCase);

        public byte[] RootPublic => root.RawData;
        public string LeafKeyName { get; } = KeyPrefix + Guid.NewGuid().ToString("N");

        public Authority()
        {
            leafKey = new ECDsaCng(CngKey.Create(CngAlgorithm.ECDsaP256, LeafKeyName, new CngKeyCreationParameters
            {
                Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider,
                KeyUsage = CngKeyUsages.Signing,
            }));
            try
            {
                using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                var req = new CertificateRequest($"CN={NamePrefix} {Convert.ToHexString(RandomNumberGenerator.GetBytes(4))}",
                    key, HashAlgorithmName.SHA256);
                req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
                req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
                req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
                var now = DateTimeOffset.UtcNow;
                root = req.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(2));
            }
            catch
            {
                leafKey.Dispose();
                DeleteKey(LeafKeyName);
                throw;
            }
        }

        public X509Certificate2 Leaf(string host) => cache.GetOrAdd(host, Issue);

        X509Certificate2 Issue(string host)
        {
            var req = new CertificateRequest("CN=CipherDNS Local", leafKey, HashAlgorithmName.SHA256);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName(host);
            req.CertificateExtensions.Add(san.Build());
            req.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(root, true, false));
            var serial = RandomNumberGenerator.GetBytes(16);
            serial[0] &= 0x7F;
            serial[0] |= 0x01;
            var now = DateTimeOffset.UtcNow;
            using var cert = req.Create(root, now.AddMinutes(-5), now.AddDays(1), serial);
            return cert.CopyWithPrivateKey(leafKey);
        }

        public void Dispose()
        {
            foreach (var c in cache.Values) c.Dispose();
            cache.Clear();
            leafKey.Dispose();
            DeleteKey(LeafKeyName);
            root.Dispose();
        }
    }

    /// <summary>Deletes a temporary CipherDNS key by name (crash recovery).</summary>
    public static void DeleteKey(string name)
    {
        if (!name.StartsWith(KeyPrefix, StringComparison.Ordinal)) return;
        try
        {
            if (!CngKey.Exists(name, CngProvider.MicrosoftSoftwareKeyStorageProvider)) return;
            using var k = CngKey.Open(name, CngProvider.MicrosoftSoftwareKeyStorageProvider);
            k.Delete();
        }
        catch { }
    }

    /// <summary>Trusts the public part of the CA for the current user. Windows asks the user to confirm.</summary>
    public static void Install(Authority a)
    {
        using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        using var pub = new X509Certificate2(a.RootPublic);
        store.Add(pub);
    }

    /// <summary>Removes every CipherDNS session CA from the current user's trusted roots.</summary>
    public static int RemoveAll()
    {
        using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        var found = store.Certificates.Where(c => c.Subject.Contains(NamePrefix, StringComparison.Ordinal)).ToArray();
        foreach (var c in found) { store.Remove(c); c.Dispose(); }
        return found.Length;
    }
}
