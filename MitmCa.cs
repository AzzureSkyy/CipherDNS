using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace CipherDNS;

/// <summary>
/// Local certificate authority used to decrypt HTTPS for header scrubbing. Nothing here ever leaves the machine.
///
/// Permanent CA (installed by the installer): generated on this machine at install time (never shipped), so no two
/// installs share a key. The private key is a non-exportable key in the machine key store (readable only by
/// SYSTEM / Administrators, and its bytes can't be extracted through the crypto API). The public certificate is trusted
/// in LocalMachine\Root and valid for 10 years, back-dated a day so a slightly wrong system clock can't reject it, and
/// it is renewed automatically within a year of expiry. The uninstaller removes both.
///
/// Session CA (fallback when no permanent CA is installed): in-memory key, 12 h lifetime, trusted per user only and
/// removed on disconnect or on the next launch after a crash.
///
/// Per-site certificates are issued by whichever CA is in use. Windows' TLS stack cannot use memory-only keys, so the
/// key behind them is a temporary, non-exportable named key in the user's key store, deleted on disconnect and on crash recovery.
/// </summary>
static class MitmCa
{
    public const string NamePrefix = "CipherDNS Session CA";
    public const string PermanentName = "CipherDNS Local Root CA";
    const string PermanentKeyName = "CipherDNSLocalRootCA"; // no "CipherDNS-" prefix: DeleteKey() must never touch it
    const string KeyPrefix = "CipherDNS-";
    static readonly TimeSpan SessionLifetime = TimeSpan.FromHours(12);
    static readonly TimeSpan PermanentLifetime = TimeSpan.FromDays(3650);
    static readonly TimeSpan PermanentRenewWithin = TimeSpan.FromDays(365);
    static readonly TimeSpan CaRenewMargin = TimeSpan.FromMinutes(15);

    public sealed class Authority : IDisposable
    {
        readonly X509Certificate2 root;
        readonly ECDsa caKey;
        readonly X509SignatureGenerator signer;
        readonly ECDsa leafKey;
        readonly ConcurrentDictionary<string, (X509Certificate2 Cert, DateTimeOffset Issued)> cache = new(StringComparer.OrdinalIgnoreCase);

        public bool Permanent { get; }
        public byte[] RootPublic => root.RawData;
        public string LeafKeyName { get; } = KeyPrefix + Guid.NewGuid().ToString("N");
        public DateTimeOffset RootNotAfter { get; }

        // Everything is back-dated so a system clock that is a bit slow (VM resume, boot before time sync) can't reject us.
        TimeSpan Backdate => Permanent ? TimeSpan.FromDays(1) : TimeSpan.FromHours(1);
        TimeSpan LeafLifetime => Permanent ? TimeSpan.FromDays(30) : TimeSpan.FromHours(2);
        TimeSpan LeafReissueAfter => Permanent ? TimeSpan.FromDays(1) : TimeSpan.FromHours(1);

        /// <summary>False shortly before the CA certificate expires; the proxy then stops decrypting.</summary>
        public bool Usable => DateTimeOffset.UtcNow < RootNotAfter - CaRenewMargin;

        /// <summary>A new in-memory session CA.</summary>
        public Authority() : this(null, null) { }

        Authority(ECDsa? key, X509Certificate2? rootCert)
        {
            Permanent = rootCert != null;
            // Unnamed CNG key (session): lives only in this process's memory and can't be exported.
            caKey = key ?? new ECDsaCng(CngKey.Create(CngAlgorithm.ECDsaP256, null, new CngKeyCreationParameters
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
                if (rootCert != null)
                {
                    root = rootCert;
                    RootNotAfter = new DateTimeOffset(rootCert.NotAfter.ToUniversalTime());
                }
                else
                {
                    var subject = new X500DistinguishedName($"CN={NamePrefix} {Convert.ToHexString(RandomNumberGenerator.GetBytes(4))}");
                    var now = DateTimeOffset.UtcNow;
                    RootNotAfter = now + SessionLifetime;
                    // Signing goes through the generator, so the CA key is never wrapped into a certificate object.
                    root = CreateRoot(subject, signer, now - Backdate, RootNotAfter);
                }
            }
            catch
            {
                Dispose();
                throw;
            }
        }

        /// <summary>The installed permanent CA, renewed if it is close to expiry; null when it isn't installed or can't be used.</summary>
        public static Authority? OpenPermanent()
        {
            ECDsa? key = null;
            X509Certificate2? cert = null;
            try
            {
                key = OpenKey(create: false);
                if (key == null) return null;
                cert = FindRoot(key);
                if (cert == null || cert.NotAfter - DateTime.Now < PermanentRenewWithin)
                {
                    try { Provision(); } catch { }
                    cert?.Dispose();
                    cert = FindRoot(key);
                }
                if (cert == null || cert.NotBefore > DateTime.Now || cert.NotAfter <= DateTime.Now) { key.Dispose(); cert?.Dispose(); return null; }
                return new Authority(key, cert);
            }
            catch
            {
                key?.Dispose();
                cert?.Dispose();
                return null;
            }
        }

        static X509Certificate2 CreateRoot(X500DistinguishedName subject, X509SignatureGenerator gen, DateTimeOffset from, DateTimeOffset to)
        {
            var req = new CertificateRequest(subject, gen.PublicKey, HashAlgorithmName.SHA256);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(gen.PublicKey, false));
            return req.Create(subject, gen, from, to, RandomSerial());
        }

        internal static X509Certificate2 CreatePermanentRoot(ECDsa key, X500DistinguishedName subject)
        {
            var now = DateTimeOffset.UtcNow;
            return CreateRoot(subject, X509SignatureGenerator.CreateForECDsa(key), now - TimeSpan.FromDays(1), now + PermanentLifetime);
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
            if (System.Net.IPAddress.TryParse(host, out var ip)) san.AddIpAddress(ip); else san.AddDnsName(host);
            req.CertificateExtensions.Add(san.Build());
            req.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(
                root.Extensions.OfType<X509SubjectKeyIdentifierExtension>().First()));
            var now = DateTimeOffset.UtcNow;
            var notAfter = now + LeafLifetime < RootNotAfter ? now + LeafLifetime : RootNotAfter;
            using var cert = req.Create(root.SubjectName, signer, now - Backdate, notAfter, RandomSerial());
            return cert.CopyWithPrivateKey(leafKey);
        }

        /// <summary>
        /// Builds a real certificate chain for a throw-away site certificate against the Windows trust store.
        /// Returns null when the CA is trusted, valid now, and valid for a long time; otherwise the reason.
        /// </summary>
        public string? SelfTest()
        {
            try
            {
                using var leaf = Issue("selftest.cipherdns.invalid");
                using var chain = new X509Chain();
                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
                if (!chain.Build(leaf))
                    return "chain does not validate: " + string.Join("; ", chain.ChainStatus.Select(s => s.StatusInformation.Trim()));
                if (chain.ChainElements.Count != 2 || chain.ChainElements[1].Certificate.Thumbprint != root.Thumbprint)
                    return "chain does not end at the CipherDNS root";
                if (Permanent && root.NotAfter < DateTime.Now.AddYears(5))
                    return "root certificate is not valid for long enough";
                return null;
            }
            catch (Exception ex) { return ex.Message; }
        }

        public void Dispose()
        {
            foreach (var e in cache.Values) e.Cert.Dispose();
            cache.Clear();
            leafKey.Dispose();
            DeleteKey(LeafKeyName);
            caKey.Dispose(); // for the permanent CA this only closes the handle; the stored key stays
            root?.Dispose();
        }
    }

    static ECDsa? OpenKey(bool create)
    {
        var provider = CngProvider.MicrosoftSoftwareKeyStorageProvider;
        if (CngKey.Exists(PermanentKeyName, provider, CngKeyOpenOptions.MachineKey))
            return new ECDsaCng(CngKey.Open(PermanentKeyName, provider, CngKeyOpenOptions.MachineKey));
        if (!create) return null;
        return new ECDsaCng(CngKey.Create(CngAlgorithm.ECDsaP256, PermanentKeyName, new CngKeyCreationParameters
        {
            Provider = provider,
            KeyCreationOptions = CngKeyCreationOptions.MachineKey,
            KeyUsage = CngKeyUsages.Signing,
            ExportPolicy = CngExportPolicies.None,
        }));
    }

    /// <summary>The newest still-valid permanent root in LocalMachine\Root that belongs to the given key.</summary>
    static X509Certificate2? FindRoot(ECDsa key)
    {
        var spki = key.ExportSubjectPublicKeyInfo();
        using var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly);
        X509Certificate2? best = null;
        foreach (var c in store.Certificates)
        {
            var ok = c.Subject.Contains(PermanentName, StringComparison.Ordinal)
                && c.NotBefore <= DateTime.Now && c.NotAfter > DateTime.Now
                && c.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(spki);
            if (ok && (best == null || c.NotAfter > best.NotAfter)) { best?.Dispose(); best = c; }
            else c.Dispose();
        }
        return best;
    }

    public static bool IsPermanentInstalled()
    {
        try
        {
            using var key = OpenKey(create: false);
            if (key == null) return false;
            using var cert = FindRoot(key);
            return cert != null;
        }
        catch { return false; }
    }

    /// <summary>Creates (or renews) the permanent CA and trusts it machine-wide. Needs administrator rights.</summary>
    public static void Provision()
    {
        using var key = OpenKey(create: true)!;
        using var existing = FindRoot(key);
        if (existing == null || existing.NotAfter - DateTime.Now <= PermanentRenewWithin)
        {
            var subject = existing?.SubjectName
                ?? new X500DistinguishedName($"CN={PermanentName} {Convert.ToHexString(RandomNumberGenerator.GetBytes(4))}");
            using var fresh = Authority.CreatePermanentRoot(key, subject);
            using var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadWrite);
            store.Add(fresh);
            // Tidy: drop older certificates for the same key (e.g. the one that was about to expire).
            var spki = key.ExportSubjectPublicKeyInfo();
            foreach (var c in store.Certificates.ToArray())
            {
                if (c.Subject.Contains(PermanentName, StringComparison.Ordinal) && c.Thumbprint != fresh.Thumbprint
                    && c.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(spki))
                    store.Remove(c);
                c.Dispose();
            }
        }
        RemovePermanentCertificates(StoreLocation.CurrentUser);
    }

    /// <summary>Installer entry point: provision, then prove it works. 0 = ok, 10 = could not install, 11 = installed but failed verification.</summary>
    public static int InstallPermanent()
    {
        try { Provision(); }
        catch { return 10; }
        using var ca = Authority.OpenPermanent();
        if (ca == null) return 10;
        return ca.SelfTest() == null ? 0 : 11;
    }

    static int RemovePermanentCertificates(StoreLocation location)
    {
        var removed = 0;
        try
        {
            using var store = new X509Store(StoreName.Root, location);
            store.Open(OpenFlags.ReadWrite);
            foreach (var c in store.Certificates.Where(c => c.Subject.Contains(PermanentName, StringComparison.Ordinal)).ToArray())
            { store.Remove(c); c.Dispose(); removed++; }
        }
        catch { }
        return removed;
    }

    /// <summary>Removes the permanent CA's certificates and deletes its key.</summary>
    public static int RemovePermanent()
    {
        var removed = RemovePermanentCertificates(StoreLocation.LocalMachine)
            + RemovePermanentCertificates(StoreLocation.CurrentUser);
        try
        {
            if (CngKey.Exists(PermanentKeyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, CngKeyOpenOptions.MachineKey))
            {
                using var k = CngKey.Open(PermanentKeyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, CngKeyOpenOptions.MachineKey);
                k.Delete();
            }
        }
        catch { }
        try { RemoveAll(); } catch { }
        return removed;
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

    /// <summary>Trusts the public part of a session CA for the current user. Windows asks the user to confirm.</summary>
    public static void Install(Authority a)
    {
        using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        using var pub = X509CertificateLoader.LoadCertificate(a.RootPublic);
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
