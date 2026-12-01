using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace CipherDNS;

/// <summary>
/// Session-only local certificate authority used to decrypt HTTPS for header scrubbing.
/// The CA private key exists only in memory and is non-exportable (it can sign, but its bytes can't be read out through
/// the crypto API or end up in a file), the CA lives for a few hours, and its public certificate is trusted in the
/// per-user store only and removed on disconnect or on the next launch after a crash. A leftover public certificate
/// without its key is harmless. Per-site certificates are short-lived and re-issued hourly.
/// Windows' TLS stack cannot use memory-only keys, so the key behind the per-site certificates is a temporary,
/// non-exportable named key in the user's key store; it is deleted on disconnect and on crash recovery.
/// </summary>
static class MitmCa
{
    public const string NamePrefix = "CipherDNS Session CA";
    const string KeyPrefix = "CipherDNS-";
    static readonly TimeSpan CaLifetime = TimeSpan.FromHours(12);
    static readonly TimeSpan CaRenewMargin = TimeSpan.FromMinutes(15);
    static readonly TimeSpan LeafLifetime = TimeSpan.FromHours(2);
    static readonly TimeSpan LeafReissueAfter = TimeSpan.FromHours(1);

    public sealed class Authority : IDisposable
    {
        readonly X509Certificate2 root;
        readonly ECDsa caKey;
        readonly X509SignatureGenerator signer;
        readonly ECDsa leafKey;
        readonly ConcurrentDictionary<string, (X509Certificate2 Cert, DateTimeOffset Issued)> cache = new(StringComparer.OrdinalIgnoreCase);

        public byte[] RootPublic => root.RawData;
        public string LeafKeyName { get; } = KeyPrefix + Guid.NewGuid().ToString("N");
        public DateTimeOffset RootNotAfter { get; }

        /// <summary>False shortly before the CA certificate expires; the proxy then stops decrypting until you reconnect.</summary>
        public bool Usable => DateTimeOffset.UtcNow < RootNotAfter - CaRenewMargin;

        public Authority()
        {
            // Unnamed CNG key: lives only in this process's memory and can't be exported.
            caKey = new ECDsaCng(CngKey.Create(CngAlgorithm.ECDsaP256, null, new CngKeyCreationParameters
            {
                KeyUsage = CngKeyUsages.Signing,
                ExportPolicy = CngExportPolicies.None,
            }));
            signer = X509SignatureGenerator.CreateForECDsa(caKey);
            leafKey = new ECDsaCng(CngKey.Create(CngAlgorithm.ECDsaP256, LeafKeyName, new CngKeyCreationParameters
            {
                Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider,
                KeyUsage = CngKeyUsages.Signing,
                ExportPolicy = CngExportPolicies.None,
            }));
            try
            {
                var subject = new X500DistinguishedName($"CN={NamePrefix} {Convert.ToHexString(RandomNumberGenerator.GetBytes(4))}");
                var req = new CertificateRequest(subject, signer.PublicKey, HashAlgorithmName.SHA256);
                req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
                req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
                req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(signer.PublicKey, false));
                var now = DateTimeOffset.UtcNow;
                RootNotAfter = now + CaLifetime;
                // Signing goes through the generator, so the CA key is never wrapped into a certificate object.
                root = req.Create(subject, signer, now.AddMinutes(-5), RootNotAfter, RandomSerial());
            }
            catch
            {
                Dispose();
                throw;
            }
        }

        static byte[] RandomSerial()
        {
            var serial = RandomNumberGenerator.GetBytes(16);
            serial[0] &= 0x7F;
            serial[0] |= 0x01;
            return serial;
        }

        public X509Certificate2 Leaf(string host)
        {
            if (cache.TryGetValue(host, out var e) && DateTimeOffset.UtcNow - e.Issued < LeafReissueAfter) return e.Cert;
            // The replaced certificate is left to the finalizer: handshakes already in flight may still be using it.
            var fresh = Issue(host);
            cache[host] = (fresh, DateTimeOffset.UtcNow);
            return fresh;
        }

        X509Certificate2 Issue(string host)
        {
            var req = new CertificateRequest("CN=CipherDNS Local", leafKey, HashAlgorithmName.SHA256);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName(host);
            req.CertificateExtensions.Add(san.Build());
            req.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(
                root.Extensions.OfType<X509SubjectKeyIdentifierExtension>().First()));
            var now = DateTimeOffset.UtcNow;
            var notAfter = now + LeafLifetime < RootNotAfter ? now + LeafLifetime : RootNotAfter;
            using var cert = req.Create(root.SubjectName, signer, now.AddMinutes(-5), notAfter, RandomSerial());
            return cert.CopyWithPrivateKey(leafKey);
        }

        public void Dispose()
        {
            foreach (var e in cache.Values) e.Cert.Dispose();
            cache.Clear();
            leafKey.Dispose();
            DeleteKey(LeafKeyName);
            caKey.Dispose();
            root?.Dispose();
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
