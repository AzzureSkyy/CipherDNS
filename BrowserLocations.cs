using System.Security.Cryptography;
using System.Text;

namespace CipherDNS;

record BrowserLocation(double Latitude, double Longitude, double Accuracy);

static class BrowserLocations
{
    static readonly BrowserLocation[] Pool =
    [
        new(37.7749, -122.4194, 25_000),
        new(40.7128, -74.0060, 25_000),
        new(41.8781, -87.6298, 25_000),
        new(47.6062, -122.3321, 25_000),
        new(45.5152, -122.6784, 25_000),
        new(39.7392, -104.9903, 25_000),
        new(30.2672, -97.7431, 25_000),
        new(33.4484, -112.0740, 25_000),
        new(43.6532, -79.3832, 25_000),
        new(51.5074, -0.1278, 25_000),
        new(48.8566, 2.3522, 25_000),
        new(52.5200, 13.4050, 25_000),
    ];

    static byte[] sessionKey = RandomNumberGenerator.GetBytes(32);

    public static void NewSession() => sessionKey = RandomNumberGenerator.GetBytes(32);

    public static BrowserLocation ForHost(string host)
    {
        var input = Encoding.UTF8.GetBytes(Convert.ToHexString(sessionKey) + "|" + Gpus.SiteKey(host));
        var hash = SHA256.HashData(input);
        var index = BitConverter.ToUInt32(hash, 0) % (uint)Pool.Length;
        return Pool[index];
    }
}
