using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace CipherDNS;

/// <summary>
/// Injects a small script at the top of HTML pages that makes WebGL / WebGPU report an older GPU than the real one
/// (see <see cref="Gpus"/>), makes the page see a different monitor / screen (see <see cref="Displays"/>) and the
/// OS of the current browser identity, and can return a coarse synthetic browser location. Runs only on traffic the local proxy can read: plain HTTP, and HTTPS when the user opted in to
/// the session-only local certificate. The script is allowed through a page's Content-Security-Policy by adding its
/// SHA-256 hash, so the policy is not weakened for anything else. Nothing leaves the machine.
/// Limits: only the reported names change (limits and extension lists still describe the real GPU); dedicated workers,
/// and pages that set their policy with a meta tag, are not covered.
/// </summary>
static class PageInjector
{
    const string Template = """
(function(){
'use strict';
var V=@@V@@,R=@@R@@,GV=@@GV@@,GA=@@GA@@,GD=@@GD@@;
var SC=@@SC@@,DPR=@@DPR@@,NU=@@NU@@,NA=@@NA@@,NP=@@NP@@,NV=@@NV@@,NT=@@NT@@;
var UAB=@@UAB@@,UAP=@@UAP@@;
var ts=Function.prototype.toString,nat=new WeakMap();
var reg=function(w,o,n){try{nat.set(w,ts.call(o));if(n)Object.defineProperty(w,'name',{value:n,configurable:true})}catch(e){}return w};
var tw=function toString(){var s=nat.get(this);return s===undefined?ts.call(this):s};
nat.set(tw,ts.call(ts));
try{Object.defineProperty(Function.prototype,'toString',{value:tw,writable:true,configurable:true,enumerable:false})}catch(e){}
var def=function(o,k,v,src){try{Object.defineProperty(o,k,{value:reg(v,src||v,k),writable:true,configurable:true,enumerable:true})}catch(e){}};
var acc=function(o,k,v){try{
if(!o)return;var p=o,d;
while(p&&!(d=Object.getOwnPropertyDescriptor(p,k)))p=Object.getPrototypeOf(p);
if(!d||!d.get)return;
var g=function(){return v};reg(g,d.get,d.get.name);
Object.defineProperty(o,k,{get:g,set:d.set,enumerable:d.enumerable,configurable:true});
}catch(e){}};
@@GEO@@
@@GPU@@
[window.WebGLRenderingContext,window.WebGL2RenderingContext].forEach(function(C){
try{
if(!C||!C.prototype)return;
var o=C.prototype.getParameter;
var w=function getParameter(p){if(p===37445)return V;if(p===37446)return R;return o.apply(this,arguments)};
def(C.prototype,'getParameter',w,o);
}catch(e){}
});
try{
if(window.GPUAdapter){
var P=GPUAdapter.prototype;
var wrap=function(r){return new Proxy(r,{get:function(t,k){if(k==='vendor')return GV;if(k==='architecture')return GA;if(k==='device')return '';if(k==='description')return GD;var v=t[k];return typeof v==='function'?v.bind(t):v}})};
var d=Object.getOwnPropertyDescriptor(P,'info');
if(d&&d.get){
var g0=d.get;
var g1=function(){return wrap(g0.call(this))};
reg(g1,g0,'get info');
Object.defineProperty(P,'info',{get:g1,set:d.set,enumerable:d.enumerable,configurable:true});
}
var ri=P.requestAdapterInfo;
if(typeof ri==='function'){
var w2=function requestAdapterInfo(){return ri.apply(this,arguments).then(wrap)};
def(P,'requestAdapterInfo',w2,ri);
}
}
}catch(e){}
@@ENDGPU@@
@@SCREEN@@
try{
var sp=window.Screen&&Screen.prototype;
acc(sp,'width',SC[0]);acc(sp,'height',SC[1]);acc(sp,'availWidth',SC[2]);acc(sp,'availHeight',SC[3]);
acc(sp,'colorDepth',SC[4]);acc(sp,'pixelDepth',SC[4]);acc(sp,'availLeft',0);acc(sp,'availTop',0);
acc(window,'devicePixelRatio',DPR);
}catch(e){}
@@ENDSCREEN@@
try{
var np=window.Navigator&&Navigator.prototype;
var uad=UAP?Object.freeze({brands:Object.freeze(UAB),mobile:false,platform:UAP,toJSON:function(){return{brands:this.brands,mobile:this.mobile,platform:this.platform}},getHighEntropyValues:function(h){var r={brands:this.brands,mobile:false,platform:this.platform};(h||[]).forEach(function(k){if(k==='architecture')r[k]='x86';else if(k==='bitness')r[k]='64';else if(k==='model')r[k]='';else if(k==='platformVersion')r[k]='14.0.0';else if(k==='uaFullVersion')r[k]='130.0.0.0';else if(k==='fullVersionList')r[k]=UAB});return Promise.resolve(r)}}):undefined;
acc(np,'userAgent',NU);acc(np,'appVersion',NA);acc(np,'platform',NP);acc(np,'vendor',NV);acc(np,'maxTouchPoints',NT);acc(np,'userAgentData',uad);
acc(np,'oscpu',NP==='MacIntel'?'Intel Mac OS X 10.15':undefined);
}catch(e){}
try{var s=document.currentScript;if(s&&s.parentNode)s.parentNode.removeChild(s)}catch(e){}
})();
""";

    public static (string Text, string Hash) BuildScript(string host, bool spoofGpu = true, bool obfuscateLocation = false)
    {
        var id = Identities.ForHost(host);
        var gpu = Gpus.ForHost(host);
        var screen = Displays.ForHost(host);
        var location = BrowserLocations.ForHost(host);
        var (vendor, renderer) = Gpus.Describe(gpu, id);
        static string J(string s) => JsonSerializer.Serialize(s);
        static string N(double d) => d.ToString(CultureInfo.InvariantCulture);
        var chromiumMac = id.Os == DeviceOs.Mac && (id.Name.StartsWith("Chrome", StringComparison.Ordinal)
            || id.Name.StartsWith("Edge", StringComparison.Ordinal) || id.Name.StartsWith("Opera", StringComparison.Ordinal));
        var brand = id.Name.StartsWith("Edge", StringComparison.Ordinal) ? "Microsoft Edge"
            : id.Name.StartsWith("Opera", StringComparison.Ordinal) ? "Opera" : "Google Chrome";
        var uaBrands = chromiumMac ? $"[{{\"brand\":\"Not_A Brand\",\"version\":\"99\"}},{{\"brand\":{J(brand)},\"version\":\"130\"}},{{\"brand\":\"Chromium\",\"version\":\"130\"}}]" : "[]";
        var geo = obfuscateLocation ? """
try{
var gp=window.Geolocation&&Geolocation.prototype;
var nativeGeo;
try{nativeGeo=navigator.geolocation}catch(e){}
var seq=1,watches=new Map();
var coords=function(){return Object.freeze({latitude:@@LAT@@,longitude:@@LON@@,accuracy:@@ACC@@,altitude:null,altitudeAccuracy:null,heading:null,speed:null,toJSON:function(){return{latitude:this.latitude,longitude:this.longitude,accuracy:this.accuracy,altitude:null,altitudeAccuracy:null,heading:null,speed:null}}})};
var pos=function(){return Object.freeze({coords:coords(),timestamp:Date.now(),toJSON:function(){return{coords:this.coords,timestamp:this.timestamp}}})};
var emit=function(cb){setTimeout(function(){try{cb(pos())}catch(e){}},0)};
var get=function getCurrentPosition(ok,err,opt){if(typeof ok!=='function')throw new TypeError('The callback provided as parameter 1 is not a function.');emit(ok)};
var watch=function watchPosition(ok,err,opt){if(typeof ok!=='function')throw new TypeError('The callback provided as parameter 1 is not a function.');var id=seq++;emit(ok);watches.set(id,setInterval(function(){try{ok(pos())}catch(e){}},30000));return id};
var clear=function clearWatch(id){var t=watches.get(Number(id));if(t!==undefined){clearInterval(t);watches.delete(Number(id))}};
if(gp){
var g0=gp.getCurrentPosition,w0=gp.watchPosition,c0=gp.clearWatch;
def(gp,'getCurrentPosition',get,g0);def(gp,'watchPosition',watch,w0);def(gp,'clearWatch',clear,c0);
}
if(nativeGeo){
var fakeGeo=new Proxy(nativeGeo,{get:function(t,k){if(k==='getCurrentPosition')return get;if(k==='watchPosition')return watch;if(k==='clearWatch')return clear;var v=t[k];return typeof v==='function'?v.bind(t):v}});
var np0=window.Navigator&&Navigator.prototype;
if(np0)acc(np0,'geolocation',fakeGeo);
}
var pp=window.Permissions&&Permissions.prototype,q0=pp&&pp.query;
if(typeof q0==='function'){
var query=function query(d){var r=q0.apply(this,arguments);if(!d||d.name!=='geolocation')return r;return Promise.resolve(r).then(function(s){return new Proxy(s,{get:function(t,k){if(k==='state')return'granted';var v=t[k];return typeof v==='function'?v.bind(t):v}})})};
def(pp,'query',query,q0);
}
}catch(e){}
""".Replace("@@LAT@@", N(location.Latitude)).Replace("@@LON@@", N(location.Longitude)).Replace("@@ACC@@", N(location.Accuracy)) : "";
        var text = Template.Replace("\r\n", "\n")
            .Replace("@@V@@", J(vendor)).Replace("@@R@@", J(renderer))
            .Replace("@@GV@@", J(gpu.Maker)).Replace("@@GA@@", J(gpu.Arch))
            .Replace("@@GD@@", J(gpu.Model.Replace(" OpenGL Engine", "")))
            .Replace("@@SC@@", $"[{screen.Width},{screen.Height},{screen.AvailWidth},{screen.AvailHeight},{screen.Depth}]")
            .Replace("@@DPR@@", N(screen.Dpr))
            .Replace("@@NU@@", J(id.UserAgent)).Replace("@@NA@@", J(id.AppVersion)).Replace("@@NP@@", J(id.Platform))
            .Replace("@@NV@@", J(id.Vendor)).Replace("@@NT@@", id.Touch.ToString(CultureInfo.InvariantCulture))
            .Replace("@@UAB@@", uaBrands).Replace("@@UAP@@", chromiumMac ? J("macOS") : "null")
            .Replace("@@GEO@@", geo)
            .Replace("@@GPU@@", spoofGpu ? "if(true){" : "if(false){")
            .Replace("@@ENDGPU@@", "}")
            .Replace("@@SCREEN@@", spoofGpu ? "if(true){" : "if(false){")
            .Replace("@@ENDSCREEN@@", "}");
        return (text, "'sha256-" + Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(text))) + "'");
    }

    /// <summary>True when the request is a page navigation rather than a script / image / API call.</summary>
    public static bool IsPageRequest(IEnumerable<string> headerLines)
    {
        string? dest = null, accept = null;
        foreach (var line in headerLines)
        {
            var c = line.IndexOf(':');
            if (c <= 0) continue;
            var name = line[..c].Trim();
            if (name.Equals("Sec-Fetch-Dest", StringComparison.OrdinalIgnoreCase)) dest = line[(c + 1)..].Trim();
            else if (name.Equals("Accept", StringComparison.OrdinalIgnoreCase)) accept = line[(c + 1)..];
        }
        if (dest != null) return dest.Equals("document", StringComparison.OrdinalIgnoreCase)
            || dest.Equals("iframe", StringComparison.OrdinalIgnoreCase) || dest.Equals("frame", StringComparison.OrdinalIgnoreCase);
        return accept?.Contains("text/html", StringComparison.OrdinalIgnoreCase) == true;
    }

    /// <summary>Adds our script's hash to the directives that govern inline scripts, leaving every other rule as it was.</summary>
    internal static string AdjustCsp(string header, string token) =>
        string.Join(", ", header.Split(',').Select(p => AdjustOne(p, token)));

    static string AdjustOne(string policy, string token)
    {
        var dirs = policy.Split(';', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).ToList();
        static string Name(string d) { var i = d.IndexOf(' '); return (i < 0 ? d : d[..i]).ToLowerInvariant(); }
        var hasScript = dirs.Any(d => Name(d) is "script-src" or "script-src-elem");
        for (var i = 0; i < dirs.Count; i++)
        {
            var n = Name(dirs[i]);
            if (n is not ("script-src" or "script-src-elem") && !(n == "default-src" && !hasScript)) continue;
            var vals = dirs[i][n.Length..].Split(' ', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).ToList();
            var low = vals.Select(v => v.ToLowerInvariant()).ToList();
            // 'unsafe-inline' already allows inline scripts, unless a nonce / hash / strict-dynamic makes browsers ignore it.
            if (low.Contains("'unsafe-inline'") && !low.Any(v => v.StartsWith("'nonce-") || v.StartsWith("'sha") || v == "'strict-dynamic'")) continue;
            if (low.Count == 1 && low[0] == "'none'") vals.Clear();
            vals.Add(token);
            dirs[i] = n + " " + string.Join(' ', vals);
        }
        return string.Join("; ", dirs);
    }

    /// <summary>
    /// Copies the response from upstream to the client. HTML page responses are decoded, get the script inserted after
    /// the head tag, and are sent without a length so the connection end marks the body end; everything else is
    /// copied byte for byte.
    /// </summary>
    public static async Task Respond(Stream upstream, Stream client, string method, string host, bool spoofGpu, bool obfuscateLocation, CancellationToken ct)
    {
        Stream src = upstream;
        while (true)
        {
            if (await HeaderProxy.ReadHead(src, ct, 600) is not { } head) return;
            if (head.End < 0)
            {
                await client.WriteAsync(head.Buf.AsMemory(0, head.Total), ct);
                await src.CopyToAsync(client, ct);
                return;
            }

            var lines = Encoding.Latin1.GetString(head.Buf, 0, head.End).Split("\r\n");
            var parts = lines[0].Split(' ', 3);
            var status = parts.Length > 1 && int.TryParse(parts[1], out var s) ? s : 0;
            Stream body = new PrefixStream(head.Buf, head.End + 4, head.Total - head.End - 4, src);
            var rawHead = head.Buf.AsMemory(0, head.End + 4);

            if (status is >= 100 and < 200 and not 101)
            {
                await client.WriteAsync(rawHead, ct);
                src = body;
                continue;
            }

            string? ctype = null, cenc = null, te = null, range = null;
            long clen = -1;
            var headers = new List<(string Name, string Value)>();
            foreach (var line in lines.Skip(1))
            {
                var c = line.IndexOf(':');
                if (c <= 0) continue;
                var name = line[..c].Trim();
                var value = line[(c + 1)..].Trim();
                headers.Add((name, value));
                if (name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)) ctype = value;
                else if (name.Equals("Content-Encoding", StringComparison.OrdinalIgnoreCase)) cenc = value.ToLowerInvariant();
                else if (name.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase)) te = value.ToLowerInvariant();
                else if (name.Equals("Content-Range", StringComparison.OrdinalIgnoreCase)) range = value;
                else if (name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) && long.TryParse(value, out var l)) clen = l;
            }

            var html = ctype != null && (ctype.StartsWith("text/html", StringComparison.OrdinalIgnoreCase)
                || ctype.StartsWith("application/xhtml+xml", StringComparison.OrdinalIgnoreCase));
            var decodable = cenc is null or "" or "identity" or "gzip" or "br" or "deflate";
            var chunked = te == "chunked";
            if (status is 101 or 204 or 304 || method.Equals("HEAD", StringComparison.OrdinalIgnoreCase)
                || !html || !decodable || range != null || (te != null && !chunked))
            {
                await client.WriteAsync(rawHead, ct);
                await body.CopyToAsync(client, ct);
                return;
            }

            Stream dec = chunked ? new ChunkedStream(body) : clen >= 0 ? new LimitedStream(body, clen) : body;
            dec = cenc switch
            {
                "gzip" => new GZipStream(dec, CompressionMode.Decompress),
                "br" => new BrotliStream(dec, CompressionMode.Decompress),
                "deflate" => new ZLibStream(dec, CompressionMode.Decompress),
                _ => dec,
            };

            var buf = new byte[65536];
            var n = 0;
            var at = -1;
            while (n < buf.Length)
            {
                var r = await dec.ReadAsync(buf.AsMemory(n), ct);
                if (r == 0) break;
                n += r;
                if ((at = TagEnd(buf.AsSpan(0, n), "<head")) >= 0) break;
            }
            if (at < 0) at = TagEnd(buf.AsSpan(0, n), "<html");

            var script = at >= 0 ? BuildScript(host, spoofGpu, obfuscateLocation) : default;
            var sb = new StringBuilder(lines[0]).Append("\r\n");
            foreach (var (name, value) in headers)
            {
                if (name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)
                    || name.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase)
                    || name.Equals("Content-Encoding", StringComparison.OrdinalIgnoreCase)
                    || name.Equals("Connection", StringComparison.OrdinalIgnoreCase)
                    || name.Equals("Keep-Alive", StringComparison.OrdinalIgnoreCase)
                    || name.Equals("Content-MD5", StringComparison.OrdinalIgnoreCase)
                    || name.Equals("Digest", StringComparison.OrdinalIgnoreCase)) continue;
                var v = at >= 0 && name.Equals("Content-Security-Policy", StringComparison.OrdinalIgnoreCase)
                    ? AdjustCsp(value, script.Hash) : value;
                sb.Append(name).Append(": ").Append(v).Append("\r\n");
            }
            sb.Append("Connection: close\r\n\r\n");
            await client.WriteAsync(Encoding.Latin1.GetBytes(sb.ToString()), ct);

            if (at >= 0)
            {
                await client.WriteAsync(buf.AsMemory(0, at), ct);
                await client.WriteAsync(Encoding.UTF8.GetBytes("<script>" + script.Text + "</script>"), ct);
                await client.WriteAsync(buf.AsMemory(at, n - at), ct);
            }
            else await client.WriteAsync(buf.AsMemory(0, n), ct);
            await dec.CopyToAsync(client, ct);
            return;
        }
    }

    /// <summary>Index just past the closing '>' of the first opening tag with this name, or -1 if it isn't complete yet.</summary>
    static int TagEnd(ReadOnlySpan<byte> s, string tag)
    {
        for (var i = 0; i + tag.Length < s.Length; i++)
        {
            var k = 0;
            while (k < tag.Length && (s[i + k] | 0x20) == tag[k]) k++;
            if (k < tag.Length) continue;
            var next = s[i + tag.Length];
            if (next is not ((byte)'>' or (byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n' or (byte)'/')) continue;
            var gt = s[(i + tag.Length)..].IndexOf((byte)'>');
            return gt < 0 ? -1 : i + tag.Length + gt + 1;
        }
        return -1;
    }

    abstract class ReadOnlyStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) =>
            ReadAsync(buffer.AsMemory(offset, count), CancellationToken.None).AsTask().GetAwaiter().GetResult();
        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken ct) =>
            ReadAsync(buffer.AsMemory(offset, count), ct).AsTask();
        public abstract override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default);
    }

    /// <summary>Bytes already read past the response head, followed by the rest of the connection.</summary>
    sealed class PrefixStream(byte[] data, int offset, int count, Stream inner) : ReadOnlyStream
    {
        int off = offset, left = count;

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            if (left <= 0) return await inner.ReadAsync(buffer, ct);
            var n = Math.Min(left, buffer.Length);
            data.AsMemory(off, n).CopyTo(buffer);
            off += n;
            left -= n;
            return n;
        }
    }

    sealed class LimitedStream(Stream inner, long remaining) : ReadOnlyStream
    {
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            if (remaining <= 0) return 0;
            var r = await inner.ReadAsync(buffer[..(int)Math.Min(remaining, buffer.Length)], ct);
            remaining -= r;
            return r;
        }
    }

    /// <summary>Decodes HTTP/1.1 chunked transfer encoding (chunk extensions and trailers are ignored).</summary>
    sealed class ChunkedStream(Stream src) : ReadOnlyStream
    {
        readonly byte[] buf = new byte[8192];
        int pos, len;
        long left;
        bool done, needCrlf;

        async ValueTask<bool> Fill(CancellationToken ct)
        {
            if (pos < len) return true;
            len = await src.ReadAsync(buf.AsMemory(), ct);
            pos = 0;
            return len > 0;
        }

        async ValueTask<string?> Line(CancellationToken ct)
        {
            var sb = new StringBuilder();
            while (await Fill(ct))
            {
                var b = buf[pos++];
                if (b == '\n') return sb.ToString().TrimEnd('\r');
                sb.Append((char)b);
                if (sb.Length > 1024) throw new InvalidDataException("chunk header too long");
            }
            return null;
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            while (!done)
            {
                if (left == 0)
                {
                    if (needCrlf) { await Line(ct); needCrlf = false; }
                    var l = await Line(ct);
                    if (l == null) { done = true; break; }
                    var semi = l.IndexOf(';');
                    if (!long.TryParse((semi >= 0 ? l[..semi] : l).Trim(), System.Globalization.NumberStyles.HexNumber, null, out left))
                        throw new InvalidDataException("bad chunk size");
                    if (left == 0)
                    {
                        while (await Line(ct) is { Length: > 0 }) { }
                        done = true;
                        break;
                    }
                }
                if (!await Fill(ct)) { done = true; break; }
                var take = (int)Math.Min(Math.Min(left, buffer.Length), len - pos);
                buf.AsMemory(pos, take).CopyTo(buffer);
                pos += take;
                left -= take;
                if (left == 0) needCrlf = true;
                return take;
            }
            return 0;
        }
    }
}
