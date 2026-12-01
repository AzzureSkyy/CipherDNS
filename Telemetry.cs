using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace CipherDNS;

/// <summary>
/// Non-essential telemetry and ad / device-targeting traffic. Two parts:
/// 1) a DNS blocklist for telemetry, analytics, advertising and mobile ad-ID collector domains, handed to the engine;
/// everything needed to run Windows, install updates / drivers, activate or sign in is deliberately left out.
/// 2) rewriting of advertising IDs and basic device details in requests the proxy can read (query strings and a few
/// device headers): IDs become random values that stay the same for one site during a session but differ between sites
/// and between sessions, and screen / OS / model values are made to match the spoofed identity.
/// </summary>
static class Telemetry
{
    public const string BlockedNamesFile = "blocked-names.txt";

    static byte[] sessionKey = RandomNumberGenerator.GetBytes(32);

    public static void NewSession() => sessionKey = RandomNumberGenerator.GetBytes(32);

    // A pattern like "example.com" blocks that name and every subdomain; "telemetry.*" blocks names starting with "telemetry.".
    static readonly string[] BlockedGroups =
    [
        // Windows / Microsoft diagnostics and ads (not Windows Update, activation, Store or sign-in)
        "telemetry.microsoft.com", "watson.microsoft.com", "sqm.microsoft.com", "choice.microsoft.com",
        "events.data.microsoft.com", "vortex.data.microsoft.com", "vortex-win.data.microsoft.com",
        "ads.msn.com", "bat.bing.com",
        // Graphics driver / vendor telemetry
        "telemetry.gfe.nvidia.com", "events.gfe.nvidia.com", "ls.dtrace.nvidia.com", "nvidia.tt.omtrdc.net",
        "telemetry.*",
        // Apple / Meta ad endpoints
        "iadsdk.apple.com", "pixel.facebook.com", "an.facebook.com",
        // Google advertising and analytics
        "google-analytics.com", "analytics.google.com", "doubleclick.net", "googlesyndication.com", "googleadservices.com",
        "adservice.google.com", "app-measurement.com", "2mdn.net",
        // Ad exchanges and targeting networks
        "adnxs.com", "adsrvr.org", "amazon-adsystem.com", "criteo.com", "criteo.net", "taboola.com", "outbrain.com",
        "rubiconproject.com", "pubmatic.com", "openx.net", "casalemedia.com", "adform.net", "smartadserver.com",
        "serving-sys.com", "advertising.com", "bidswitch.net", "krxd.net", "bluekai.com", "rlcdn.com", "tapad.com",
        "mathtag.com", "agkn.com", "adsymptotic.com", "ads.yahoo.com", "analytics.yahoo.com", "sharethrough.com",
        "33across.com", "lijit.com", "contextweb.com", "yieldmo.com", "teads.tv", "demdex.net", "omtrdc.net", "2o7.net",
        "everesttech.net",
        // Measurement, verification and session recording
        "scorecardresearch.com", "quantserve.com", "quantcount.com", "moatads.com", "adsafeprotected.com",
        "doubleverify.com", "hotjar.com", "mouseflow.com", "api.segment.io", "api.mixpanel.com", "amplitude.com",
        // Mobile ad-ID and device-targeting SDKs
        "appsflyer.com", "adjust.io", "kochava.com", "singular.net", "mparticle.com", "flurry.com", "unityads.unity3d.com",
        "applovin.com", "applvn.com", "ironsrc.com", "supersonicads.com", "inmobi.com", "mopub.com", "vungle.com",
        "chartboost.com", "adcolony.com", "startappservice.com", "tapjoy.com", "fyber.com", "smaato.net", "liftoff.io",
    ];

    public static int BlockedCount => BlockedGroups.Length;

    public static string BlockedNames() =>
        "# Written by CipherDNS: non-essential telemetry and ad / device targeting.\n" + string.Join('\n', BlockedGroups) + "\n";

    static HashSet<string> Set(params string[] names) => new(names, StringComparer.OrdinalIgnoreCase);

    static readonly HashSet<string> IdParams = Set("idfa", "idfv", "gaid", "aaid", "advertising_id", "advertisingid", "android_id",
        "androidid", "device_id", "deviceid", "udid", "imei", "openudid", "oaid", "rdid", "ifa", "device_ifa", "google_aid");
    static readonly HashSet<string> ResParams = Set("sr", "screen", "res", "resolution", "screen_resolution", "screenresolution");
    static readonly HashSet<string> WidthParams = Set("sw", "screen_width", "screenwidth", "device_width", "devicewidth");
    static readonly HashSet<string> HeightParams = Set("sh", "screen_height", "screenheight", "device_height", "deviceheight");
    static readonly HashSet<string> DprParams = Set("dpr", "devicepixelratio", "device_pixel_ratio", "pixel_ratio", "pixelratio");
    static readonly HashSet<string> DepthParams = Set("color_depth", "colordepth", "screen_depth");
    static readonly HashSet<string> OsParams = Set("os", "device_os", "os_name", "osname", "device_platform");
    static readonly HashSet<string> OsVersionParams = Set("os_version", "osversion", "osv", "device_os_version");
    static readonly HashSet<string> ModelParams = Set("device_model", "devicemodel", "hw_model");
    static readonly HashSet<string> MakerParams = Set("device_make", "devicemake", "device_manufacturer", "device_brand");

    static readonly HashSet<string> DropHeaders = Set("X-Client-Data", "X-UIDH", "X-Up-Subno", "X-MSISDN", "X-Nokia-MSISDN", "X-Network-Info");
    static readonly HashSet<string> IdHeaders = Set("X-Advertising-Id", "X-Idfa", "X-Gaid", "X-Android-Id", "X-Device-Id");

    static readonly Regex ResolutionPattern = new(@"^(\d{3,5})([x×*X])(\d{3,5})$", RegexOptions.Compiled);
    static readonly Regex Digits = new(@"^\d{3,5}$", RegexOptions.Compiled);
    static readonly Regex DecimalNumber = new(@"^\d+(\.\d+)?$", RegexOptions.Compiled);
    static readonly Regex WindowsVersion = new(@"^(10|11)(\.\d+)*$", RegexOptions.Compiled);
    static readonly Regex HexId = new(@"^[0-9a-fA-F:\-]+$", RegexOptions.Compiled);
    static readonly Regex AndroidModel = new(@"Android [\d.]+; ([^;)]+)\)", RegexOptions.Compiled);
    static readonly Regex AndroidVersion = new(@"Android ([\d.]+)", RegexOptions.Compiled);
    static readonly Regex IosVersion = new(@"iPhone OS ([\d_]+)", RegexOptions.Compiled);

    /// <summary>Rewrites advertising-ID and device-detail values in the query string; everything else is left as it was.</summary>
    public static string RewritePath(string path, string host)
    {
        var q = path.IndexOf('?');
        if (q < 0 || q == path.Length - 1) return path;
        var parts = path[(q + 1)..].Split('&');
        Identity? id = null;
        Display? screen = null;
        var changed = false;
        for (var i = 0; i < parts.Length; i++)
        {
            var eq = parts[i].IndexOf('=');
            if (eq <= 0 || eq == parts[i].Length - 1) continue;
            string name, value;
            try
            {
                name = Uri.UnescapeDataString(parts[i][..eq]);
                value = Uri.UnescapeDataString(parts[i][(eq + 1)..].Replace('+', ' '));
            }
            catch (UriFormatException) { continue; }
            if (name.Length > 40) continue;

            string? fake = null;
            if (IdParams.Contains(name)) fake = Mimic(value, host, name);
            else if (ResParams.Contains(name) || WidthParams.Contains(name) || HeightParams.Contains(name) || DprParams.Contains(name)
                || DepthParams.Contains(name) || OsParams.Contains(name) || OsVersionParams.Contains(name)
                || ModelParams.Contains(name) || MakerParams.Contains(name))
            {
                id ??= Identities.ForHost(host);
                screen ??= Displays.ForHost(host);
                fake = Device(name, value, id, screen);
            }
            if (fake == null || fake == value) continue;
            parts[i] = parts[i][..(eq + 1)] + Uri.EscapeDataString(fake);
            changed = true;
        }
        return changed ? path[..(q + 1)] + string.Join('&', parts) : path;
    }

    static string? Device(string name, string value, Identity id, Display d)
    {
        if (ResParams.Contains(name) && ResolutionPattern.Match(value) is { Success: true } m)
            return $"{d.Width}{m.Groups[2].Value}{d.Height}";
        if (WidthParams.Contains(name)) return Digits.IsMatch(value) ? d.Width.ToString(CultureInfo.InvariantCulture) : null;
        if (HeightParams.Contains(name)) return Digits.IsMatch(value) ? d.Height.ToString(CultureInfo.InvariantCulture) : null;
        if (DprParams.Contains(name)) return DecimalNumber.IsMatch(value) ? d.Dpr.ToString(CultureInfo.InvariantCulture) : null;
        if (DepthParams.Contains(name)) return Regex.IsMatch(value, @"^\d{2}$") ? d.Depth.ToString(CultureInfo.InvariantCulture) : null;
        if (OsParams.Contains(name)) return value.Contains("win", StringComparison.OrdinalIgnoreCase) ? OsName(id) : null;
        if (OsVersionParams.Contains(name)) return WindowsVersion.IsMatch(value) ? OsVersion(id) : null;
        if (ModelParams.Contains(name)) return Model(id);
        if (MakerParams.Contains(name)) return Maker(id);
        return null;
    }

    /// <summary>
    /// For request headers: true when the header is one of the device / ad-ID headers handled here. newValue is the
    /// replacement, or null to drop the header.
    /// </summary>
    public static bool TryHeader(string name, string value, string host, out string? newValue)
    {
        newValue = null;
        if (DropHeaders.Contains(name)) return true;
        if (IdHeaders.Contains(name)) { newValue = Mimic(value, host, name); return true; }
        var id = Identities.ForHost(host);
        if (name.Equals("X-Device-Model", StringComparison.OrdinalIgnoreCase) || name.Equals("X-Device-Name", StringComparison.OrdinalIgnoreCase))
        { newValue = Model(id); return true; }
        if (name.Equals("X-Device-Os", StringComparison.OrdinalIgnoreCase)) { newValue = OsName(id); return true; }
        if (name.Equals("X-Device-Manufacturer", StringComparison.OrdinalIgnoreCase)) { newValue = Maker(id); return true; }
        return false;
    }

    static string OsName(Identity id) => id.Os switch { DeviceOs.Mac => "macOS", DeviceOs.Ios => "iOS", _ => "Android" };

    static string OsVersion(Identity id) => id.Os switch
    {
        DeviceOs.Mac => "10.15.7",
        DeviceOs.Ios => IosVersion.Match(id.UserAgent) is { Success: true } i ? i.Groups[1].Value.Replace('_', '.') : "17.6",
        _ => AndroidVersion.Match(id.UserAgent) is { Success: true } a ? a.Groups[1].Value : "14",
    };

    static string Model(Identity id)
    {
        switch (id.Os)
        {
            case DeviceOs.Mac: return "MacBookPro16,1";
            case DeviceOs.Ios: return "iPhone14,5";
            default:
                var m = AndroidModel.Match(id.UserAgent);
                var model = m.Success ? m.Groups[1].Value.Replace("SAMSUNG ", "").Trim() : "";
                return model.Length == 0 || model.Equals("Mobile", StringComparison.OrdinalIgnoreCase) ? "Pixel 7" : model;
        }
    }

    static string Maker(Identity id)
    {
        if (id.Os != DeviceOs.Android) return "Apple";
        var model = Model(id);
        return model.StartsWith("SM-", StringComparison.Ordinal) ? "samsung" : "Google";
    }

    /// <summary>
    /// A random replacement with the same shape as the original (UUID, hex, digits or letters), derived from the session
    /// key, the site and the parameter name: stable for one site this session, different for other sites and sessions.
    /// All-zero values are kept, because they are how a device says "limit ad tracking".
    /// </summary>
    static string Mimic(string original, string host, string name)
    {
        if (original.Length == 0 || original.Length > 128 || original.All(c => c is '0' or '-' or ':')) return original;
        var hex = HexId.IsMatch(original);
        var stream = Derive(Gpus.SiteKey(host) + "|" + name.ToLowerInvariant(), original.Length);
        var sb = new StringBuilder(original.Length);
        for (var i = 0; i < original.Length; i++)
        {
            var c = original[i];
            var b = stream[i];
            if (c is >= '0' and <= '9') sb.Append((char)('0' + b % 10));
            else if (c is >= 'a' and <= 'z') sb.Append(hex ? (char)('a' + b % 6) : (char)('a' + b % 26));
            else if (c is >= 'A' and <= 'Z') sb.Append(hex ? (char)('A' + b % 6) : (char)('A' + b % 26));
            else sb.Append(c);
        }
        // Keep a valid version-4 UUID shape.
        if (original.Length == 36 && original[8] == '-' && original[13] == '-' && original[18] == '-' && original[23] == '-')
        {
            sb[14] = '4';
            var v = "89ab"[stream[19] % 4];
            sb[19] = char.IsUpper(original[19]) ? char.ToUpperInvariant(v) : v;
        }
        return sb.ToString();
    }

    static byte[] Derive(string label, int count)
    {
        var key = sessionKey;
        var result = new byte[count];
        using var hmac = new HMACSHA256(key);
        for (int pos = 0, counter = 0; pos < count; counter++)
        {
            var block = hmac.ComputeHash(Encoding.UTF8.GetBytes(label + "#" + counter));
            var take = Math.Min(block.Length, count - pos);
            Buffer.BlockCopy(block, 0, result, pos, take);
            pos += take;
        }
        return result;
    }
}
