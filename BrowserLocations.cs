using System.Security.Cryptography;

namespace CipherDNS;

record BrowserLocation(double Latitude, double Longitude, double Accuracy);

static class BrowserLocations
{
    static byte[] sessionKey = RandomNumberGenerator.GetBytes(32);

    public static void NewSession() => sessionKey = RandomNumberGenerator.GetBytes(32);

    public static BrowserLocation ForHost(string host)
    {
        // Generate a fresh point for every injected document. Coordinates are page-facing only and never affect Windows.
        Span<byte> random = stackalloc byte[24];
        RandomNumberGenerator.Fill(random);
        for (var i = 0; i < random.Length; i++) random[i] ^= sessionKey[i];
        var latitudeUnit = BitConverter.ToUInt64(random[..8]) / (double)ulong.MaxValue;
        var longitudeUnit = BitConverter.ToUInt64(random[8..16]) / (double)ulong.MaxValue;
        var accuracyUnit = BitConverter.ToUInt64(random[16..]) / (double)ulong.MaxValue;
        var latitude = (latitudeUnit * 170.0) - 85.0;
        var longitude = (longitudeUnit * 360.0) - 180.0;
        var accuracy = 1_000.0 + (accuracyUnit * 49_000.0);
        return new(latitude, longitude, accuracy);
    }
}
