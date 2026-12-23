// =====================================================================
// FB Live-Monitor - native WinForms-Anwendung (C#, .NET Framework)
// Kein HTML, kein Browser, kein PowerShell, kein Webserver.
// Verbindet sich direkt mit der FB und liest den Paketmitschnitt.
//
// Kompilieren:
//   csc /target:winexe /codepage:65001 /out:FB-Live-Monitor.exe
//       /win32icon:fb_live_monitor.ico /r:System.dll /r:System.Core.dll
//       /r:System.Drawing.dll /r:System.Windows.Forms.dll
//       /r:System.Web.Extensions.dll FB-Live-Monitor.cs
// =====================================================================
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using Microsoft.Win32;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;

[assembly: AssemblyTitle("FB Live-Monitor")]
[assembly: AssemblyProduct("FB Monitor")]
[assembly: AssemblyDescription("Nativer Live-Monitor fuer den FB-Paketmitschnitt")]
[assembly: AssemblyVersion("1.3.3.0")]
[assembly: AssemblyFileVersion("1.3.3.0")]
[assembly: AssemblyInformationalVersion("1.3.3")]

namespace FbMonitorNative
{
    internal static class Program
    {
        [STAThread]
        private static void Main()
        {
            // Crash-Log in denselben Rechner-Unterordner wie das uebrige Log (Distribution bleibt sauber)
            string crashDir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, Environment.MachineName);
            try { Directory.CreateDirectory(crashDir); } catch { crashDir = AppDomain.CurrentDomain.BaseDirectory; }
            string crashPath = Path.Combine(crashDir, "FBLM_monitor.log");
            // Crashes immer ins Log schreiben, damit sie diagnostizierbar sind
            Application.ThreadException += delegate(object s, System.Threading.ThreadExceptionEventArgs e)
            {
                try
                {
                    File.AppendAllText(crashPath,
                        DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + "  FEHLER (UI): " + e.Exception + Environment.NewLine);
                }
                catch { }
            };
            AppDomain.CurrentDomain.UnhandledException += delegate(object s, UnhandledExceptionEventArgs e)
            {
                try
                {
                    File.AppendAllText(crashPath,
                        DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + "  FEHLER (Schwerwiegend): " + e.ExceptionObject + Environment.NewLine);
                }
                catch { }
            };
            // Ohne TargetFramework-Attribut (csc-Build) nutzt die EXE uralte TLS-Defaults;
            // RIPEstat und andere HTTPS-Dienste verlangen TLS 1.2.
            try { ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12; } catch { }
            Tools.LoadIni(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "FB-Live-Monitor.ini"));
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
        }
    }

    // ---------------- Datenmodelle ----------------
    internal sealed class WireInfo
    {
        public string Src;
        public string Dst;
        public int Proto;
        public int Sport;
        public int Dport;
        public int L4;
        public int Ttl;      // IPv4-TTL bzw. IPv6-Hop-Limit (passiver OS-Hinweis)
    }

    internal sealed class Flow
    {
        public string Key;
        public string Src;
        public string Dst;
        public string Info;
        public int Dport;
        public int Sport;
        public int Proto;
        public long Packets;
        public long Bytes;
        public double First;   // erste Sichtung im Mitschnitt (Epoch-Sekunden)
        public double Last;
        public bool SynSent, SynAckSeen, FailReported;
        public uint SynSeq;
        public readonly List<string> Payloads = new List<string>();
        public readonly List<PayloadFacts> Facts = new List<PayloadFacts>();
    }

    // Strukturierte Fakten zu einem Payload-Eintrag (nur im Speicher, nie geloggt)
    internal sealed class PayloadFacts
    {
        public string Art = "";
        public string Details = "";
        public string Warnungen = "";
        public int Redaktionen;
        public string Agent = "";
        public string Server = "";
        public readonly List<string> Extra = new List<string>();
    }

    // Gesammelte Hinweise pro Geraet (passiv aus Paketen)
    internal sealed class DevFacts
    {
        public string Hostname;    // DHCP Option 12
        public string DhcpVendor;  // DHCP Option 60 (Vendor-Klasse)
        public string MdnsHint;    // mDNS: Modell, Marke oder Dienst
        public string SsdpHint;    // SSDP: Geraetetyp
        public string HttpServer;  // HTTP-Server-Header des Geraets (Payload)
        public int TtlMax;         // hoechster gesehener TTL-Wert
        public readonly Dictionary<string, int> Agents = new Dictionary<string, int>();
        public readonly Dictionary<string, int> Codes = new Dictionary<string, int>();
        public bool DhcpParsed;
        public int DhcpType;
        public uint Lease;
        public string Router, DhcpDns, Domain, ClientId;
        public string Ja3, TlsInfo;
        public long BcastPkts, BcastBytes, McastPkts, McastBytes;
        public int MdnsPkts, SsdpPkts;
        public long TcpSyn, TcpSynAck, TcpRst, TcpSynRetrans;
        public readonly List<int> Ports = new List<int>();
        public readonly List<double> PortTimes = new List<double>();
    }

    // ---------------- Hilfsfunktionen / Parser ----------------
    internal static class Tools
    {
        private static readonly CultureInfo De = new CultureInfo("de-DE");

        public static string Hex(byte[] b)
        {
            return BitConverter.ToString(b).Replace("-", "").ToLowerInvariant();
        }

        public static byte[] Unhex(string s)
        {
            byte[] b = new byte[s.Length / 2];
            for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(s.Substring(i * 2, 2), 16);
            return b;
        }

        // PBKDF2-HMAC-SHA256 (fuer Rfc2898DeriveBytes in alten Frameworks unabhaengig)
        public static byte[] Pbkdf2(byte[] password, byte[] salt, int iterations, int length)
        {
            using (HMACSHA256 hmac = new HMACSHA256(password))
            {
                const int hlen = 32;
                int blocks = (length + hlen - 1) / hlen;
                byte[] total = new byte[blocks * hlen];
                byte[] input = new byte[salt.Length + 4];
                Array.Copy(salt, input, salt.Length);
                for (int block = 1; block <= blocks; block++)
                {
                    input[salt.Length] = (byte)(block >> 24);
                    input[salt.Length + 1] = (byte)(block >> 16);
                    input[salt.Length + 2] = (byte)(block >> 8);
                    input[salt.Length + 3] = (byte)block;
                    byte[] u = hmac.ComputeHash(input);
                    byte[] t = (byte[])u.Clone();
                    for (int c = 1; c < iterations; c++)
                    {
                        u = hmac.ComputeHash(u);
                        for (int j = 0; j < hlen; j++) t[j] ^= u[j];
                    }
                    Array.Copy(t, 0, total, (block - 1) * hlen, hlen);
                }
                byte[] result = new byte[length];
                Array.Copy(total, result, length);
                return result;
            }
        }

        public static string FmtBytes(long b)
        {
            if (b < 1024) return b.ToString("N0", De) + " B";
            if (b < 1048576) return (b / 1024.0).ToString("N1", De) + " KB";
            if (b < 1073741824) return (b / 1048576.0).ToString("N1", De) + " MB";
            return (b / 1073741824.0).ToString("N2", De) + " GB";
        }

        public static bool IsPrivate(string ip)
        {
            if (ip.IndexOf(':') >= 0)
            {
                string s = ip.ToLowerInvariant();
                return s.StartsWith("fe8") || s.StartsWith("fe9") || s.StartsWith("fea") ||
                       s.StartsWith("feb") || s.StartsWith("fc") || s.StartsWith("fd");
            }
            string[] m = ip.Split('.');
            if (m.Length != 4) return false;
            int a, b;
            if (!int.TryParse(m[0], out a) || !int.TryParse(m[1], out b)) return false;
            return a == 10 || (a == 192 && b == 168) || (a == 172 && b >= 16 && b < 32) ||
                   (a == 169 && b == 254) || (a == 100 && b >= 64 && b < 128);
        }

        public static bool IsBroadcast(string ip)
        {
            if (ip.IndexOf(':') >= 0) return ip.Length > 1 && ip[0] == 'f' && ip[1] == 'f';
            string[] m = ip.Split('.');
            if (m.Length != 4) return false;
            int a, d;
            if (!int.TryParse(m[0], out a) || !int.TryParse(m[3], out d)) return false;
            return ip == "255.255.255.255" || (a & 0xf0) == 224 || (d == 255 && IsPrivate(ip));
        }

        public static bool IsMulticast(string ip)
        {
            if (ip.IndexOf(':') >= 0) return ip.Length > 1 && (ip[0] == 'f' && (ip[1] == 'f' || ip[1] == 'e'));
            string[] m = ip.Split('.');
            int a;
            return m.Length == 4 && int.TryParse(m[0], out a) && a >= 224 && a < 240;
        }

        // HTTP: User-Agent aus Anfragen, Statuscode aus Antworten
        public static string[] HttpFacts(byte[] d, int l4)
        {
            try
            {
                int thl = (d[l4 + 12] >> 4) * 4;
                int p = l4 + thl;
                if (p < 0 || p + 4 > d.Length) return null;
                string s = Encoding.ASCII.GetString(d, p, Math.Min(d.Length - p, 900));
                if (s.StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase))
                {
                    Match m = Regex.Match(s, @"^HTTP/[\d.]+\s+(\d{3})");
                    return m.Success ? new string[] { "status", m.Groups[1].Value } : null;
                }
                Match ua = Regex.Match(s, "(?im)^user-agent:\\s*([^\\r\\n]+)");
                if (ua.Success)
                {
                    string v = ua.Groups[1].Value.Trim();
                    if (v.Length > 120) v = v.Substring(0, 120);
                    return new string[] { "agent", v };
                }
                return null;
            }
            catch { return null; }
        }

        // TLS-ClientHello -> JA3-Fingerprint und passiver Client-Hinweis
        public static string[] TlsClient(byte[] d, int l4)
        {
            try
            {
                int thl = (d[l4 + 12] >> 4) * 4;
                int p = l4 + thl;
                if (p + 12 > d.Length || d[p] != 0x16 || d[p + 5] != 0x01) return null;
                int hsEnd = Math.Min(d.Length, p + 9 + ((d[p + 6] << 16) | (d[p + 7] << 8) | d[p + 8]));
                int q = p + 9;   // Handshake-Header(4) + Version(2) + Random(32)
                if (q >= hsEnd) return null;
                int ver = (d[q] << 8) | d[q + 1];
                q += 2 + 32;
                if (q >= hsEnd) return null;
                q += 1 + d[q];   // Session-ID
                if (q + 2 > hsEnd) return null;
                int cipherLen = (d[q] << 8) | d[q + 1];
                q += 2;
                int cEnd = Math.Min(hsEnd, q + cipherLen);
                StringBuilder ciphers = new StringBuilder();
                bool grease = false;
                while (q + 1 < cEnd)
                {
                    int v = (d[q] << 8) | d[q + 1];
                    if (ciphers.Length > 0) ciphers.Append('-');
                    ciphers.Append(v);
                    if ((v & 0x0f0f) == 0x0a0a) grease = true;
                    q += 2;
                }
                q = cEnd;
                if (q >= hsEnd) return null;
                q += 1 + d[q];   // Compression
                if (q + 2 > hsEnd) return null;
                int extLen = (d[q] << 8) | d[q + 1];
                q += 2;
                int xEnd = Math.Min(hsEnd, q + extLen);
                StringBuilder exts = new StringBuilder();
                StringBuilder curves = new StringBuilder();
                StringBuilder points = new StringBuilder();
                string alpn = null;
                bool tls13 = false;
                while (q + 4 <= xEnd)
                {
                    int et = (d[q] << 8) | d[q + 1];
                    int el = (d[q + 2] << 8) | d[q + 3];
                    int ev = q + 4, ee = Math.Min(xEnd, ev + el);
                    if (exts.Length > 0) exts.Append('-');
                    exts.Append(et);
                    if ((et & 0x0f0f) == 0x0a0a) grease = true;
                    if (et == 10 && curves.Length == 0 && ev + 2 <= ee)
                    {
                        int cl = (d[ev] << 8) | d[ev + 1];
                        int cp = ev + 2, ce = Math.Min(ee, cp + cl);
                        while (cp + 1 < ce) { if (curves.Length > 0) curves.Append('-'); curves.Append((d[cp] << 8) | d[cp + 1]); cp += 2; }
                    }
                    else if (et == 11 && points.Length == 0 && ev < ee)
                    {
                        int pl = d[ev];
                        int pp = ev + 1, pe = Math.Min(ee, pp + pl);
                        while (pp < pe) { if (points.Length > 0) points.Append('-'); points.Append(d[pp]); pp++; }
                    }
                    else if (et == 0x002b) tls13 = true;
                    else if (et == 16 && alpn == null && ev + 3 <= ee)
                    {
                        int al = (d[ev + 1] << 8) | d[ev + 2];
                        if (al > 0 && ev + 3 + al <= ee)
                            alpn = Encoding.ASCII.GetString(d, ev + 3, Math.Min(al, 20)).Trim();
                    }
                    q = ee;
                }
                string ja3 = ver + "," + ciphers + "," + exts + "," + curves + "," + points;
                using (MD5 md5 = MD5.Create())
                    ja3 = BitConverter.ToString(md5.ComputeHash(Encoding.ASCII.GetBytes(ja3))).Replace("-", "").ToLowerInvariant();
                StringBuilder info = new StringBuilder();
                info.Append(tls13 ? "TLS 1.3" : (ver >= 0x0303 ? "TLS 1.2" : "TLS " + ver.ToString("x4")));
                if (!string.IsNullOrEmpty(alpn)) info.Append(" · ALPN ").Append(alpn);
                if (grease) info.Append(" · GREASE");
                return new string[] { ja3, info.ToString() };
            }
            catch { return null; }
        }

        public static string ProtoName(int p, int sport, int dport)
        {
            if (p == 1) return "ICMP";
            if (p == 58) return "ICMPv6";
            if (p == 6)
            {
                if (dport == 853 || sport == 853) return "DoT";
                if (dport == 443 || sport == 443) return "TLS";
                if (dport == 80 || sport == 80) return "HTTP";
                if (dport == 22 || sport == 22) return "SSH";
                if (dport == 1883 || sport == 1883 || dport == 8883 || sport == 8883) return "MQTT";
                if (dport == 5060 || sport == 5060 || dport == 5061 || sport == 5061) return "SIP";
                if (dport == 25 || sport == 25 || dport == 587 || sport == 587 || dport == 143 ||
                    sport == 143 || dport == 993 || sport == 993 || dport == 110 || sport == 110 ||
                    dport == 995 || sport == 995) return "Mail";
                return "TCP";
            }
            if (p == 17)
            {
                if (dport == 53 || sport == 53) return "DNS";
                if (dport == 5353 || sport == 5353) return "mDNS";
                if (dport == 1900 || sport == 1900) return "SSDP";
                if (dport == 123 || sport == 123) return "NTP";
                if (dport == 443 || sport == 443) return "QUIC";
                if (dport == 67 || sport == 67 || dport == 68 || sport == 68) return "DHCP";
                if (dport == 546 || sport == 546 || dport == 547 || sport == 547) return "DHCPv6";
                if (dport == 3478 || sport == 3478 || dport == 5349 || sport == 5349) return "STUN";
                if (dport == 1194 || sport == 1194) return "OpenVPN";
                if (dport == 51820 || sport == 51820) return "WireGuard";
                if (dport == 5355 || sport == 5355) return "LLMNR";
                if (dport == 137 || sport == 137 || dport == 138 || sport == 138 ||
                    dport == 139 || sport == 139) return "NetBIOS";
                return "UDP";
            }
            if (p == 2) return "IGMP";
            if (p == 50) return "ESP";
            if (p == 51) return "AH";
            return "IP/" + p;
        }

        public static string Fmt6(byte[] d, int o)
        {
            string[] g = new string[8];
            for (int i = 0; i < 8; i++) g[i] = ((d[o + 2 * i] << 8) | d[o + 2 * i + 1]).ToString("x");
            int best = -1, bestLen = 0, cur = -1, curLen = 0;
            for (int i = 0; i < 8; i++)
            {
                if (g[i] == "0")
                {
                    if (cur < 0) cur = i;
                    curLen++;
                    if (curLen > bestLen) { best = cur; bestLen = curLen; }
                }
                else { cur = -1; curLen = 0; }
            }
            if (bestLen < 2) return string.Join(":", g);
            return string.Join(":", g.Take(best)) + "::" + string.Join(":", g.Skip(best + bestLen));
        }

        public static WireInfo ParseEther(byte[] d, int linkType)
        {
            if (d == null || d.Length < 20) return null;
            // AVM liefert vor jedem Frame ein 8-Byte-Pseudo-Header
            // (z. B. 00 00 00 00 01 00 00 00). Erkennen anhand der
            // EtherType-/IP-Versionsbytes und entsprechend versetzen.
            bool raw = linkType == 14 || linkType == 12 || linkType == 101;
            if (raw)
            {
                int ipOff = 0;
                int ver = d[0] >> 4;
                if (ver != 4 && ver != 6 && d.Length > 28)
                {
                    int ver2 = d[8] >> 4;
                    if (ver2 == 4 || ver2 == 6) ipOff = 8;
                }
                ver = d[ipOff] >> 4;
                if (ver == 4) return ParseIPv4(d, ipOff);
                if (ver == 6) return ParseIPv6(d, ipOff);
                return null;
            }
            if (d.Length < 34) return null;
            int off = 14;
            int et = (d[off - 2] << 8) | d[off - 1];
            if (et != 0x0800 && et != 0x86dd && et != 0x8100 && d.Length > 22)
            {
                int et2 = (d[20] << 8) | d[21];
                if (et2 == 0x0800 || et2 == 0x86dd || et2 == 0x8100) off = 22;
            }
            if (off == 14)
            {
                et = (d[off - 2] << 8) | d[off - 1];
                if (et == 0x8100)
                {
                    if (d.Length < 38) return null;
                    off = 18;
                }
            }
            else
            {
                et = (d[off - 2] << 8) | d[off - 1];
                if (et == 0x8100)
                {
                    if (d.Length < 42) return null;
                    off = 26;
                }
            }
            int etype = (d[off - 2] << 8) | d[off - 1];
            if (etype == 0x86dd) return ParseIPv6(d, off);
            if (etype == 0x0800) return ParseIPv4(d, off);
            return null;
        }

        private static WireInfo ParseIPv4(byte[] d, int ip)
        {
            if (ip + 20 > d.Length || (d[ip] >> 4) != 4) return null;
            int ihl = (d[ip] & 15) * 4;
            int proto = d[ip + 9];
            string src = d[ip + 12] + "." + d[ip + 13] + "." + d[ip + 14] + "." + d[ip + 15];
            string dst = d[ip + 16] + "." + d[ip + 17] + "." + d[ip + 18] + "." + d[ip + 19];
            int l4 = ip + ihl;
            int sport = 0, dport = 0;
            if ((proto == 6 || proto == 17) && l4 + 4 <= d.Length)
            {
                sport = (d[l4] << 8) | d[l4 + 1];
                dport = (d[l4 + 2] << 8) | d[l4 + 3];
            }
            return new WireInfo { Src = src, Dst = dst, Proto = proto, Sport = sport, Dport = dport, L4 = l4, Ttl = d[ip + 8] };
        }

        private static WireInfo ParseIPv6(byte[] d, int ip)
        {
            if (ip + 40 > d.Length) return null;
            int nh = d[ip + 6];
            int l4 = ip + 40;
            int guard = 0;
            while (guard++ < 4)
            {
                if (nh == 0 || nh == 43 || nh == 60)
                {
                    if (l4 + 8 > d.Length) return null;
                    int nl = d[l4];
                    l4 += (d[l4 + 1] + 1) * 8;
                    nh = nl;
                }
                else if (nh == 44)
                {
                    if (l4 + 8 > d.Length) return null;
                    nh = d[l4];
                    l4 += 8;
                }
                else break;
            }
            int sport = 0, dport = 0;
            if ((nh == 6 || nh == 17) && l4 + 4 <= d.Length)
            {
                sport = (d[l4] << 8) | d[l4 + 1];
                dport = (d[l4 + 2] << 8) | d[l4 + 3];
            }
            return new WireInfo { Src = Fmt6(d, ip + 8), Dst = Fmt6(d, ip + 24), Proto = nh, Sport = sport, Dport = dport, L4 = l4, Ttl = d[ip + 7] };
        }

        public static string ExtractInfo(byte[] d, WireInfo e)
        {
            try
            {
                if (e.Proto == 17 && (e.Dport == 5353 || e.Sport == 5353)) return MdnsName(d, e.L4);
                if (e.Proto == 17 && (e.Dport == 1900 || e.Sport == 1900)) return SsdpInfo(d, e.L4);
                if (e.Proto == 17 && (e.Dport == 53 || e.Sport == 53)) return DnsName(d, e.L4);
                if (e.Proto == 6 && e.Dport == 443) return TlsSni(d, e.L4);
                if (e.Proto == 6 && e.Dport == 80) return HttpHost(d, e.L4);
            }
            catch { }
            return null;
        }

        // Klartext-Inhalte NUR fuer unverschluesselte Protokolle, mit Entfernung sensibler Felder
        public static bool IsHttpPort(int p)
        {
            return p == 80 || p == 8080 || p == 8000 || p == 8081 || p == 8888 ||
                   p == 3000 || p == 5000 || p == 8008 || p == 8090 || p == 9000;
        }

        public static string ExtractPayload(byte[] d, WireInfo e)
        {
            try
            {
                if (e.Proto == 17 && (e.Dport == 53 || e.Sport == 53))
                {
                    string name = DnsName(d, e.L4);
                    if (name == null) return null;
                    int p = e.L4 + 8;
                    bool answer = p + 4 <= d.Length && (d[p + 2] & 0x80) != 0;
                    return (answer ? "DNS-Antwort: " : "DNS-Query: ") + name;
                }
                if (e.Proto == 6 && (IsHttpPort(e.Dport) || IsHttpPort(e.Sport)))
                {
                    int thl = (d[e.L4 + 12] >> 4) * 4;
                    int p = e.L4 + thl;
                    if (p < 0 || p >= d.Length) return null;
                    string s = Encoding.ASCII.GetString(d, p, Math.Min(d.Length - p, 900));
                    if (!Regex.IsMatch(s, "HTTP/[12]", RegexOptions.IgnoreCase)) return null;
                    s = Regex.Replace(s, "(?im)^(cookie|set-cookie|authorization|proxy-authorization|x-api-key|password|passwd|token)\\s*:\\s*.*$", "$1: [entfernt]");
                    s = Regex.Replace(s, "(?i)(password|passwd|token|api_key|apikey)=[^&\\s]+", "$1=[entfernt]");
                    s = Regex.Replace(s, "(?i)bearer\\s+[a-z0-9._-]+", "Bearer [entfernt]");
                    s = s.Replace("\r\n", "\n").Replace("\r", "\n").Replace("\t", " ");
                    s = Regex.Replace(s, "[^ -~\\n]", "");
                    s = s.Trim();
                    // Anzeige aufbereiten: Anfrage-/Statuszeile oben, Header und Body eingerueckt
                    StringBuilder pretty = new StringBuilder();
                    string[] rows = s.Split(new char[] { '\n' }, StringSplitOptions.RemoveEmptyEntries);
                    for (int i = 0; i < rows.Length; i++)
                    {
                        string row = rows[i].Trim();
                        if (row.Length == 0) continue;
                        pretty.AppendLine(i == 0 ? row : "  " + row);
                        if (pretty.Length > 420) break;
                    }
                    string nice = pretty.ToString().TrimEnd();
                    return nice.Length > 450 ? nice.Substring(0, 450) + " …" : nice;
                }
                if (e.Proto == 6 && (e.Dport == 1883 || e.Sport == 1883))
                {
                    PayloadFacts pf = ParsePayloadFacts(d, e);
                    return pf == null ? null : "MQTT: " + pf.Details;
                }
                if (e.Proto == 17 && (e.Dport == 123 || e.Sport == 123))
                {
                    PayloadFacts pf = ParsePayloadFacts(d, e);
                    return pf == null ? null : "NTP: " + pf.Details;
                }
            }
            catch { }
            return null;
        }

        // Strukturierte Fakten zum Klartext-Inhalt - alles nur im Arbeitsspeicher
        public static PayloadFacts ParsePayloadFacts(byte[] d, WireInfo e)
        {
            try
            {
                PayloadFacts pf = new PayloadFacts();
                if (e.Proto == 17 && (e.Dport == 53 || e.Sport == 53))
                {
                    int p = e.L4 + 8;
                    if (p + 12 > d.Length) return null;
                    int flags = (d[p + 2] << 8) | d[p + 3];
                    // Fragename direkt aus der Frage-Sektion (funktioniert fuer Query und Antwort)
                    StringBuilder qb = new StringBuilder();
                    int q = p + 12, lq = q, typ = 0;
                    while (lq < d.Length && d[lq] != 0 && (d[lq] & 0xc0) == 0)
                    {
                        int ll = d[lq];
                        if (lq + 1 + ll >= d.Length) break;
                        if (qb.Length > 0) qb.Append('.');
                        qb.Append(Encoding.ASCII.GetString(d, lq + 1, ll).ToLowerInvariant());
                        lq += 1 + ll;
                    }
                    if (lq + 3 < d.Length) typ = (d[lq + 1] << 8) | d[lq + 2];
                    string name = qb.ToString();
                    string tn = typ == 1 ? "A" : typ == 28 ? "AAAA" : typ == 5 ? "CNAME" :
                                typ == 15 ? "MX" : typ == 16 ? "TXT" : typ == 12 ? "PTR" : typ > 0 ? "TYP" + typ : "";
                    StringBuilder det = new StringBuilder();
                    string[] ans = DnsAnswers(d, e.L4);   // Paare [IP, Domain]
                    if (ans != null && ans.Length >= 2)
                    {
                        for (int i = 0; i + 1 < ans.Length && i < 8; i += 2)
                            det.Append(ans[i + 1]).Append(" -> ").Append(ans[i]).Append(' ');
                        if (tn.Length > 0) det.Append('(').Append(tn).Append(") ");
                    }
                    else
                    {
                        if (!string.IsNullOrEmpty(name)) det.Append(name).Append(' ');
                        if (tn.Length > 0) det.Append('(').Append(tn).Append(") ");
                    }
                    pf.Art = "DNS";
                    pf.Details = det.ToString().Trim();
                    if (!string.IsNullOrEmpty(name)) pf.Extra.Add(Lang.T("Frage", "Query") + ": " + name);
                    if (tn.Length > 0) pf.Extra.Add(Lang.T("Typ", "Type") + ": " + tn);
                    if (ans != null)
                        for (int i = 0; i + 1 < ans.Length && i < 8; i += 2)
                            pf.Extra.Add(Lang.T("Antwort", "Answer") + ": " + ans[i + 1] + " -> " + ans[i]);
                    List<string> warn = new List<string>();
                    if ((flags & 0x0f) == 3) warn.Add("NXDOMAIN");
                    if (!string.IsNullOrEmpty(name))
                    {
                        string[] labs = name.Split('.');
                        foreach (string lab in labs) if (lab.Length > 28) { warn.Add("langes Label (Tunnel?)"); break; }
                        if (labs.Length > 6) warn.Add("viele Labels (Tunnel?)");
                    }
                    pf.Warnungen = string.Join(", ", warn.ToArray());
                    return pf;
                }
                if (e.Proto == 6 && (IsHttpPort(e.Dport) || IsHttpPort(e.Sport)))
                {
                    int thl = (d[e.L4 + 12] >> 4) * 4;
                    int p = e.L4 + thl;
                    if (p < 0 || p >= d.Length) return null;
                    string s = Encoding.ASCII.GetString(d, p, Math.Min(d.Length - p, 1200));
                    if (!Regex.IsMatch(s, "HTTP/[12]", RegexOptions.IgnoreCase)) return null;
                    string first = s.Split(new string[] { "\r\n", "\n" }, StringSplitOptions.None)[0].Trim();
                    Match method = Regex.Match(first, @"^([A-Z]+)\s+(\S+)");
                    Match status = Regex.Match(first, @"HTTP/[\d.]+\s+(\d{3})");
                    string ua = Regex.Match(s, "(?im)^user-agent:\\s*([^\\r\\n]+)").Groups[1].Value.Trim();
                    string sv = Regex.Match(s, "(?im)^server:\\s*([^\\r\\n]+)").Groups[1].Value.Trim();
                    string ct = Regex.Match(s, "(?im)^content-type:\\s*([^\\r\\n]+)").Groups[1].Value.Trim();
                    string loc = Regex.Match(s, "(?im)^location:\\s*([^\\r\\n]+)").Groups[1].Value.Trim();
                    pf.Art = "HTTP";
                    pf.Agent = ua.Length > 90 ? ua.Substring(0, 90) : ua;
                    pf.Server = sv.Length > 50 ? sv.Substring(0, 50) : sv;
                    pf.Redaktionen =
                        Regex.Matches(s, "(?im)^(cookie|set-cookie|authorization|proxy-authorization|x-api-key|password|passwd|token)\\s*:").Count +
                        Regex.Matches(s, "(?i)(password|passwd|token|api_key|apikey)=[^&\\s]+").Count +
                        Regex.Matches(s, @"(?i)bearer\s+[a-z0-9._-]+").Count;
                    StringBuilder det = new StringBuilder();
                    if (method.Success) det.Append(method.Groups[1].Value).Append(' ').Append(method.Groups[2].Value);
                    else if (status.Success) det.Append("Antwort ").Append(status.Groups[1].Value);
                    if (ct.Length > 0) det.Append(" · ").Append(ct);
                    if (sv.Length > 0) det.Append(" · ").Append(sv);
                    if (loc.Length > 0) det.Append(" → ").Append(loc);
                    pf.Details = det.ToString();
                    // Zusaetzliche Felder fuer die Detail-Anzeige (nie Cookies/Tokens/Passwoerter)
                    string host = Regex.Match(s, "(?im)^host:\\s*([^\\r\\n]+)").Groups[1].Value.Trim();
                    string clen = Regex.Match(s, "(?im)^content-length:\\s*([^\\r\\n]+)").Groups[1].Value.Trim();
                    if (method.Success) pf.Extra.Add(Lang.T("Methode", "Method") + ": " + method.Groups[1].Value);
                    if (method.Success) pf.Extra.Add(Lang.T("Pfad", "Path") + ": " + method.Groups[2].Value);
                    if (status.Success) pf.Extra.Add(Lang.T("Status", "Status") + ": " + status.Groups[1].Value);
                    if (host.Length > 0) pf.Extra.Add("Host: " + host);
                    if (pf.Agent.Length > 0) pf.Extra.Add("User-Agent: " + pf.Agent);
                    if (pf.Server.Length > 0) pf.Extra.Add("Server: " + pf.Server);
                    if (ct.Length > 0) pf.Extra.Add("Content-Type: " + ct);
                    if (clen.Length > 0) pf.Extra.Add("Content-Length: " + clen);
                    if (loc.Length > 0) pf.Extra.Add("Location: " + loc);
                    List<string> warn = new List<string>();
                    if (Regex.IsMatch(s, @"(?im)^authorization:\s*basic")) warn.Add("Basic-Auth im Klartext");
                    if (Regex.IsMatch(s, @"(?im)^upgrade:\s*websocket")) warn.Add("WebSocket-Upgrade");
                    if (Regex.IsMatch(s, "(?i)(password|passwd|token|api_key|apikey)=")) warn.Add("Zugangsdaten im Klartext");
                    pf.Warnungen = string.Join(", ", warn.ToArray());
                    return pf;
                }
                if (e.Proto == 6 && (e.Dport == 1883 || e.Sport == 1883) && e.L4 + 2 <= d.Length)
                {
                    int thl = (d[e.L4 + 12] >> 4) * 4;
                    int p = e.L4 + thl;
                    if (p + 2 > d.Length) return null;
                    int typ = d[p] >> 4;
                    string topic = typ == 3 ? "PUBLISH" : typ == 8 ? "SUBSCRIBE" : typ == 1 ? "CONNECT" : "MSG-Typ " + typ;
                    if (typ == 3 && p + 5 <= d.Length)
                    {
                        int tl = (d[p + 2] << 8) | d[p + 3];
                        if (p + 4 + tl <= d.Length) topic = Encoding.ASCII.GetString(d, p + 4, tl);
                    }
                    pf.Art = "MQTT";
                    pf.Details = topic.Length > 90 ? topic.Substring(0, 90) : topic;
                    pf.Extra.Add(Lang.T("MQTT-Typ", "MQTT type") + ": " +
                        (typ == 3 ? "PUBLISH" : typ == 8 ? "SUBSCRIBE" : typ == 1 ? "CONNECT" : "TYP " + typ));
                    pf.Extra.Add(Lang.T("Topic", "Topic") + ": " + pf.Details);
                    return pf;
                }
                if (e.Proto == 17 && (e.Dport == 123 || e.Sport == 123) && e.L4 < d.Length)
                {
                    int v = d[e.L4], vn = (v >> 3) & 7, mode = v & 7;
                    pf.Art = "NTP";
                    pf.Details = "NTPv" + vn + " " + (mode == 3 ? "Client" : mode == 4 ? "Server" : "Modus " + mode);
                    pf.Extra.Add(Lang.T("Version", "Version") + ": NTPv" + vn);
                    pf.Extra.Add(Lang.T("Modus", "Mode") + ": " + mode);
                    return pf;
                }
                return null;
            }
            catch { return null; }
        }

        // Auffaellige Pakete, die im Reiter Probleme gemeldet werden
        public static string PacketIssue(byte[] d, WireInfo e)
        {
            try
            {
                if (e.L4 < 0 || e.L4 >= d.Length) return null;
                if (e.Proto == 1 || e.Proto == 58)
                {
                    int type = d[e.L4];
                    if (type == 3) return "ICMP: Ziel nicht erreichbar (" + e.Dst + ")";
                    if (type == 11) return "ICMP: Zeitueberschreitung (" + e.Dst + ")";
                    if (type == 5) return "ICMP: Redirect durch " + e.Dst;
                }
                if (e.Proto == 17 && (e.Dport == 53 || e.Sport == 53))
                {
                    int p = e.L4 + 8;
                    if (p + 4 <= d.Length)
                    {
                        int flags = (d[p + 2] << 8) | d[p + 3];
                        if ((flags & 0x8000) != 0)
                        {
                            int rcode = flags & 0x0F;
                            if (rcode == 3) return "DNS: Name nicht gefunden (NXDOMAIN) von " + e.Dst;
                            if (rcode != 0) return "DNS-Fehler " + rcode + " von " + e.Dst;
                        }
                    }
                }
            }
            catch { }
            return null;
        }

        // DHCP-Optionen: Hostname, Vendor-Klasse, Lease, Router, DNS, Domain, Client-ID
        // Laufzeit aus /cgi-bin/system_status (Sekunden), mehrere Antwortformate
        // FRITZOS system_status: erste beiden 6-stelligen Bloecke nach dem Modell,
        // consisting of Stunden-Tage-Monate-Jahre (je 2 Ziffern). Funktioniert ohne Login.
        public static string UptimeText(string body, bool english)
        {
            if (!string.IsNullOrEmpty(body))
            {
                MatchCollection blocks = Regex.Matches(body, @"\b\d{6}\b");
                if (blocks.Count >= 2)
                {
                    string digits = blocks[0].Value + blocks[1].Value;
                    if (digits.Length >= 8)
                    {
                        int h, d, mo, y;
                        if (int.TryParse(digits.Substring(0, 2), out h) && int.TryParse(digits.Substring(2, 2), out d) &&
                            int.TryParse(digits.Substring(4, 2), out mo) && int.TryParse(digits.Substring(6, 2), out y) &&
                            h < 24 && d < 32 && mo < 13)
                        {
                            return y + (english ? " y " : " J ") + mo + (english ? " m " : " M ") +
                                   d + (english ? " d " : " T ") + h + (english ? " h" : " Std");
                        }
                    }
                }
            }
            long sec = UptimeSeconds(body);
            if (sec <= 0) return null;
            TimeSpan ts = TimeSpan.FromSeconds(sec);
            return ts.Days + (english ? " d " : " T ") + ts.Hours.ToString("00") + ":" + ts.Minutes.ToString("00");
        }

        public static long UptimeSeconds(string body)
        {
            if (string.IsNullOrEmpty(body)) return 0;
            string t = body.Trim();
            if (Regex.IsMatch(t, "^\\d+$")) return long.Parse(t);
            // zuerst zusammengesetzte Formate wie "12 Tage 03:45", sonst würde nur "12" gegriffen
            Match m = Regex.Match(body, @"(?i)(?:up\s+|laufzeit\s*[:=]?\s*|uptime\s*[:=]?\s*)?(\d+)\s*(?:days?|Tage)\s*[, ]+\s*(\d{1,2}):(\d{2})");
            if (m.Success)
            {
                long d, h, mi;
                if (long.TryParse(m.Groups[1].Value, out d) && long.TryParse(m.Groups[2].Value, out h) &&
                    long.TryParse(m.Groups[3].Value, out mi)) return d * 86400 + h * 3600 + mi * 60;
            }
            m = Regex.Match(body, "(?i)<uptime>\\s*(\\d+)\\s*</uptime>");
            if (!m.Success) m = Regex.Match(body, "(?i)[\"']uptime[\"']\\s*:\\s*[\"']?(\\d+)");
            if (!m.Success) m = Regex.Match(body, "(?i)(?:laufzeit|uptime)\\s*[:=]?\\s*(\\d+)");
            if (!m.Success) m = Regex.Match(body, "(?i)uptime[^0-9]{0,24}(\\d{3,})");
            long sec;
            if (m.Success && long.TryParse(m.Groups[1].Value, out sec)) return sec;
            // Boot-Zeit als Unix-Zeitstempel
            m = Regex.Match(body, "(?i)(?:boot|start)(?:zeit|time)?\\s*[:=]?\\s*(\\d{9,11})");
            if (m.Success && long.TryParse(m.Groups[1].Value, out sec))
            {
                double up = (DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds - sec;
                if (up > 0 && up < 60 * 60 * 24 * 365 * 20) return (long)up;
            }
            return 0;
        }

        public static string[] DhcpFacts(byte[] d, int l4)
        {
            try
            {
                int start = l4 + 8;
                int p = start + 236;   // UDP-Header + fester DHCP-Teil
                if (p + 4 > d.Length) return null;
                if (d[p] != 0x63 || d[p + 1] != 0x82 || d[p + 2] != 0x53 || d[p + 3] != 0x63) return null;
                p += 4;
                string host = null, vend = null, type = null, lease = null, router = null, dns = null, domain = null, cid = null;
                while (p + 2 <= d.Length)
                {
                    int code = d[p];
                    if (code == 0) { p++; continue; }
                    if (code == 255) break;
                    int len = d[p + 1];
                    if (p + 2 + len > d.Length) break;
                    int v = p + 2;
                    if (code == 12 && host == null) host = Encoding.ASCII.GetString(d, v, len).Trim('\0').Trim();
                    else if (code == 60 && vend == null) vend = Encoding.ASCII.GetString(d, v, len).Trim();
                    else if (code == 53 && len > 0 && type == null) type = d[v].ToString(CultureInfo.InvariantCulture);
                    else if (code == 51 && len >= 4 && lease == null)
                        lease = ((uint)((d[v] << 24) | (d[v + 1] << 16) | (d[v + 2] << 8) | d[v + 3])).ToString(CultureInfo.InvariantCulture);
                    else if (code == 3 && len >= 4 && router == null) router = IpFromBytes(d, v);
                    else if (code == 6 && len >= 4 && dns == null)
                    {
                        List<string> ips = new List<string>();
                        for (int o = v; o + 4 <= v + len; o += 4) ips.Add(IpFromBytes(d, o));
                        dns = string.Join(", ", ips);
                    }
                    else if (code == 15 && domain == null) domain = Encoding.ASCII.GetString(d, v, len).Trim('\0').Trim();
                    else if (code == 61 && cid == null && len > 0) cid = Hex(d.Skip(v).Take(Math.Min(len, 10)).ToArray());
                    p += 2 + len;
                }
                if (host == null && vend == null && type == null) return null;
                return new string[] { host, vend, type, lease, router, dns, domain, cid, IpFromBytes(d, start + 16) };
            }
            catch { return null; }
        }

        private static string IpFromBytes(byte[] d, int o)
        {
            if (o < 0 || o + 4 > d.Length) return null;
            return d[o] + "." + d[o + 1] + "." + d[o + 2] + "." + d[o + 3];
        }

        // mDNS: Modell, Marke oder Dienst (nur solange kein Hinweis vorliegt aufgerufen)
        public static string MdnsHint(byte[] d, int l4)
        {
            try
            {
                int p = l4 + 8;
                if (p >= d.Length) return null;
                string s = Encoding.ASCII.GetString(d, p, Math.Min(d.Length - p, 900));
                Match m = Regex.Match(s, "(?i)model=([\\x21-\\x7e]{1,40})");
                if (m.Success) return m.Groups[1].Value.Trim();
                if (s.Contains("companion-link") || s.Contains("_raop") || s.Contains("_airplay")) return "Apple";
                m = Regex.Match(s, "(iPhone|iPad|MacBook|iMac)[ \\x21-\\x7e]{0,24}");
                if (m.Success) return m.Value.Trim();
                if (s.Contains("_googlecast")) return "Google Cast";
                if (s.Contains("_hap._tcp")) return "HomeKit";
                if (s.Contains("_ipp._tcp") || s.Contains("_printer") || s.Contains("pdl-datastream")) return "Drucker";
                return null;
            }
            catch { return null; }
        }

        // SSDP: Geraetetyp aus der Gerätebeschreibung
        public static string SsdpHint(byte[] d, int l4)
        {
            try
            {
                int p = l4 + 8;
                if (p >= d.Length) return null;
                string s = Encoding.ASCII.GetString(d, p, Math.Min(d.Length - p, 600));
                if (s.IndexOf("MediaRenderer", StringComparison.OrdinalIgnoreCase) >= 0) return "DLNA-Mediengerät";
                if (s.IndexOf("MediaServer", StringComparison.OrdinalIgnoreCase) >= 0) return "DLNA-Medienserver";
                if (s.IndexOf("InternetGatewayDevice", StringComparison.OrdinalIgnoreCase) >= 0) return "Router (UPnP)";
                if (s.IndexOf("Printer", StringComparison.OrdinalIgnoreCase) >= 0) return "Drucker (UPnP)";
                return null;
            }
            catch { return null; }
        }

        // Vermutetes System - nur passiv (DHCP, mDNS, TTL), keine aktiven Scans
        public static string OsGuess(DevFacts f)
        {
            if (f == null) return null;
            if (f.DhcpVendor != null)
            {
                string v = f.DhcpVendor.ToLowerInvariant();
                if (v.Contains("msft") || v.Contains("windows")) return "Windows (DHCP)";
                if (v.Contains("android")) return "Android (DHCP)";
                if (v.Contains("apple") || v.Contains("mac")) return "Apple (DHCP)";
                if (v.Contains("xbox")) return "Xbox (DHCP)";
                if (v.Contains("playstation")) return "PlayStation (DHCP)";
                if (v.Contains("dhcpcd") || v.Contains("udhcp") || v.Contains("isc") || v.Contains("busybox") || v.Contains("openwrt")) return "Linux (DHCP)";
            }
            if (f.Hostname != null)
            {
                string h = f.Hostname.ToLowerInvariant();
                if (h.Contains("android")) return "Android (Name)";
                if (h.StartsWith("desktop-") || h.StartsWith("windows")) return "Windows (Name)";
                if (h.StartsWith("iphone") || h.StartsWith("ipad") || h.Contains("macbook") || h.StartsWith("imac")) return "Apple (Name)";
            }
            if (f.SsdpHint != null) return f.SsdpHint;
            if (f.MdnsHint != null)
            {
                string m = f.MdnsHint.ToLowerInvariant();
                if (f.MdnsHint == "Apple" || m.Contains("iphone") || m.Contains("ipad") || m.Contains("macbook") || m.Contains("imac")) return "Apple (mDNS)";
                return f.MdnsHint;
            }
            if (f.TtlMax > 0)
            {
                if (f.TtlMax >= 250) return "Netzwerkgerät (TTL 255)";
                if (f.TtlMax >= 120) return "Windows? (TTL " + f.TtlMax + ")";
                if (f.TtlMax >= 40) return "Linux/Unix (TTL " + f.TtlMax + ")";
                return "TTL " + f.TtlMax;
            }
            return null;
        }

        // Zufalls-MAC (Privatsphäre-Modus): lokal verwaltetes Bit gesetzt, kein Multicast-Bit
        public static bool IsRandomMac(string mac)
        {
            if (string.IsNullOrEmpty(mac) || mac.Length < 2) return false;
            byte first;
            if (!byte.TryParse(mac.Substring(0, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out first)) return false;
            return (first & 0x02) != 0 && (first & 0x01) == 0;
        }

        // L4-Offset erneut bestimmen (IPv4/IPv6, VLAN)
        private static int FindL4(byte[] d)
        {
            int off = 14;
            int et = (d[off - 2] << 8) | d[off - 1];
            if (et == 0x8100) off = 18;
            int et2 = (d[off - 2] << 8) | d[off - 1];
            if (et2 == 0x86dd) return TcpOffset(d, off, false);
            return off + (d[off] & 15) * 4;
        }

        private static int TcpOffset(byte[] d, int ip, bool udp)
        {
            if (udp) return ip + 20 + 8; // IPv4 + UDP
            int thl = (d[ip + 12] >> 4) * 4;
            return ip + 40 + thl;        // IPv6 + TCP
        }

        private static string MdnsName(byte[] d, int l4)
        {
            try
            {
                int p = l4 + 8;
                string s = Encoding.ASCII.GetString(d, p, Math.Min(d.Length - p, 600));
                Match m = Regex.Match(s, "_[a-z0-9-]+\\._(?:tcp|udp)", RegexOptions.IgnoreCase);
                if (m.Success) return "mDNS " + m.Value.ToLowerInvariant();
                m = Regex.Match(s, "(?i)name=([^;\\r\\n]+)");
                return m.Success ? "mDNS " + m.Groups[1].Value.Trim() : null;
            }
            catch { return null; }
        }

        private static string SsdpInfo(byte[] d, int l4)
        {
            try
            {
                int p = l4 + 8;
                string s = Encoding.ASCII.GetString(d, p, Math.Min(d.Length - p, 600));
                Match m = Regex.Match(s, "urn:[a-z0-9:._-]+", RegexOptions.IgnoreCase);
                if (m.Success) return "SSDP " + m.Value;
                m = Regex.Match(s, "(?im)^server:\\s*([^\\r\\n]+)");
                if (m.Success) return "SSDP " + m.Groups[1].Value.Trim();
                m = Regex.Match(s, "(?im)^(?:st|nt):\\s*([^\\r\\n]+)");
                return m.Success ? "SSDP " + m.Groups[1].Value.Trim() : null;
            }
            catch { return null; }
        }

        private static string DnsName(byte[] d, int l4)
        {
            try
            {
                int p = l4 + 8; // UDP-Header
                if (p + 12 > d.Length) return null;
                int flags = (d[p + 2] << 8) | d[p + 3];
                int qd = (d[p + 4] << 8) | d[p + 5];
                if (qd < 1 || (flags & 0x8000) != 0) return null;
                int q = p + 12;
                List<string> labels = new List<string>();
                int hops = 0;
                while (q < d.Length && hops++ < 10)
                {
                    int len = d[q];
                    if (len == 0) break;
                    if ((len & 0xc0) != 0 || len > 63 || q + 1 + len > d.Length) return null;
                    labels.Add(Encoding.ASCII.GetString(d, q + 1, len));
                    q += 1 + len;
                }
                return labels.Count > 0 ? string.Join(".", labels.ToArray()).ToLowerInvariant() : null;
            }
            catch { return null; }
        }

        // DNS-Antworten: IP -> Domain (A/AAAA). Nur Antworten, keine Anfragen.
        private static string DnsNameAt(byte[] d, int p, int baseOff, out int next, int hops)
        {
            next = p + 1;
            if (p < 0 || p >= d.Length || hops > 8) return null;
            List<string> labels = new List<string>();
            int q = p;
            bool jumped = false;
            while (q < d.Length && d[q] != 0)
            {
                int len = d[q];
                if ((len & 0xc0) == 0xc0)
                {
                    if (q + 1 >= d.Length) break;
                    if (!jumped) next = q + 2;
                    int ptr = ((len & 0x3f) << 8) | d[q + 1];
                    q = baseOff + ptr;
                    jumped = true;
                    if (hops++ > 8) break;
                    continue;
                }
                if ((len & 0xc0) != 0 || len > 63 || q + 1 + len > d.Length) break;
                labels.Add(Encoding.ASCII.GetString(d, q + 1, len));
                q += 1 + len;
            }
            if (!jumped) next = q + 1;
            return labels.Count > 0 ? string.Join(".", labels.ToArray()).ToLowerInvariant() : null;
        }

        public static string[] DnsAnswers(byte[] d, int l4)
        {
            try
            {
                int p = l4 + 8;
                if (p + 12 > d.Length) return null;
                int flags = (d[p + 2] << 8) | d[p + 3];
                if ((flags & 0x8000) == 0) return null;   // keine Antwort
                int qd = (d[p + 4] << 8) | d[p + 5];
                int an = (d[p + 6] << 8) | d[p + 7];
                if (an < 1 || an > 30 || qd > 30) return null;
                int q = p + 12, nx;
                for (int i = 0; i < qd; i++)
                {
                    DnsNameAt(d, q, p, out nx, 0);
                    if (nx <= q || nx + 4 > d.Length) return null;
                    q = nx + 4;
                }
                List<string> res = new List<string>();
                for (int i = 0; i < an && q + 10 <= d.Length; i++)
                {
                    string name = DnsNameAt(d, q, p, out nx, 0);
                    if (name == null || nx + 10 > d.Length) break;
                    int typ = (d[nx] << 8) | d[nx + 1];
                    int rd = (d[nx + 8] << 8) | d[nx + 9];
                    int ro = nx + 10;
                    if (ro + rd > d.Length) break;
                    if ((typ == 1 && rd == 4) || (typ == 28 && rd == 16))
                    {
                        string ip = typ == 1 ? IpFromBytes(d, ro) : Fmt6(d, ro).ToLowerInvariant();
                        if (ip != null) { res.Add(ip); res.Add(name); }
                    }
                    q = ro + rd;
                }
                return res.Count > 0 ? res.ToArray() : null;
            }
            catch { return null; }
        }

        private static string TlsSni(byte[] d, int l4)
        {
            try
            {
                int thl = (d[l4 + 12] >> 4) * 4;
                int p = l4 + thl;
                if (p < 0 || p + 9 > d.Length) return null;
                if (d[p] != 0x16 || d[p + 5] != 0x01) return null;
                int hsEnd = Math.Min(d.Length, p + 9 + ((d[p + 6] << 16) | (d[p + 7] << 8) | d[p + 8]));
                int q = p + 9 + 2 + 32;
                if (q >= hsEnd) return null;
                q += 1 + d[q];
                if (q + 2 > hsEnd) return null;
                q += 2 + ((d[q] << 8) | d[q + 1]);
                if (q + 1 > hsEnd) return null;
                q += 1 + d[q];
                if (q + 2 > hsEnd) return null;
                int extEnd = Math.Min(hsEnd, q + 2 + ((d[q] << 8) | d[q + 1]));
                q += 2;
                while (q + 4 <= extEnd)
                {
                    int et = (d[q] << 8) | d[q + 1];
                    int el = (d[q + 2] << 8) | d[q + 3];
                    if (et == 0)
                    {
                        int s = q + 4;
                        if (s + 5 > extEnd || d[s + 2] != 0) return null;
                        int nl = (d[s + 3] << 8) | d[s + 4];
                        s += 5;
                        if (nl > 0 && s + nl <= d.Length) return Encoding.ASCII.GetString(d, s, nl).ToLowerInvariant();
                        return null;
                    }
                    q += 4 + el;
                }
                return null;
            }
            catch { return null; }
        }

        private static string HttpHost(byte[] d, int l4)
        {
            try
            {
                int thl = (d[l4 + 12] >> 4) * 4;
                int p = l4 + thl;
                if (p < 0 || p >= d.Length) return null;
                int end = Math.Min(d.Length, p + 700);
                string s = Encoding.ASCII.GetString(d, p, end - p);
                if (!Regex.IsMatch(s, "HTTP/1", RegexOptions.IgnoreCase)) return null;
                Match m = Regex.Match(s, "host:\\s*([a-z0-9.\\-]+)", RegexOptions.IgnoreCase);
                return m.Success ? m.Groups[1].Value.ToLowerInvariant() : null;
            }
            catch { return null; }
        }

        public static bool ReadExactly(Stream s, byte[] buf, int off, int count)
        {
            int got = 0;
            while (got < count)
            {
                int n = s.Read(buf, off + got, count - got);
                if (n <= 0) return false;
                got += n;
            }
            return true;
        }

        public static uint BigEndian32(byte[] b, int o)
        {
            return ((uint)b[o] << 24) | ((uint)b[o + 1] << 16) | ((uint)b[o + 2] << 8) | b[o + 3];
        }

        public static uint U32(byte[] b, int o, bool little)
        {
            if (little) return ((uint)b[o + 3] << 24) | ((uint)b[o + 2] << 16) | ((uint)b[o + 1] << 8) | b[o];
            return BigEndian32(b, o);
        }

        public static string TimeText(double epochSeconds)
        {
            return new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)
                .AddSeconds(epochSeconds).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", De);
        }

        private static readonly List<KeyValuePair<string, string>> CategoryRules = new List<KeyValuePair<string, string>>();
        private static readonly List<KeyValuePair<string, string>> NameRules = new List<KeyValuePair<string, string>>();
        private static readonly Dictionary<string, string> OuiMap = new Dictionary<string, string>();
        public static string SearchUrl = "https://duckduckgo.com/?q={0}";

        public static void LoadIni(string path)
        {
            CategoryRules.Clear();
            NameRules.Clear();
            OuiMap.Clear();
            SearchUrl = "https://duckduckgo.com/?q={0}";
            string section = "";
            try
            {
                foreach (string raw in File.ReadAllLines(path))
                {
                    string line = raw.Trim();
                    if (line.Length == 0 || line.StartsWith(";") || line.StartsWith("#")) continue;
                    if (line.StartsWith("[") && line.EndsWith("]"))
                    {
                        section = line.Substring(1, line.Length - 2).Trim();
                        continue;
                    }
                    int i = line.IndexOf('=');
                    if (i < 1) continue;
                    string key = line.Substring(0, i).Trim();
                    string value = line.Substring(i + 1).Trim();
                    if (key.Length == 0 || value.Length == 0) continue;
                    if (section == "Category") CategoryRules.Add(new KeyValuePair<string, string>(key, value));
                    else if (section == "VendorFromName") NameRules.Add(new KeyValuePair<string, string>(key, value));
                    else if (section == "Dictionary" && key.Length == 6) OuiMap[key.ToUpperInvariant()] = value;
                    else if (section == "Search" && key.Equals("url", StringComparison.OrdinalIgnoreCase) &&
                             value.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) SearchUrl = value;
                }
            }
            catch { }
        }

        public static string Category(string host)
        {
            if (string.IsNullOrEmpty(host)) return null;
            string h = host.ToLowerInvariant();
            foreach (KeyValuePair<string, string> rule in CategoryRules)
                if (Regex.IsMatch(h, rule.Value)) return rule.Key;
            return null;
        }
        public static string Flag(string code)
        {
            if (string.IsNullOrEmpty(code) || code.Length < 2) return "";
            char a = char.ToUpperInvariant(code[0]);
            char b = char.ToUpperInvariant(code[1]);
            if (a < 'A' || a > 'Z' || b < 'A' || b > 'Z') return "";
            return char.ConvertFromUtf32(0x1F1E6 + (a - 'A')) + char.ConvertFromUtf32(0x1F1E6 + (b - 'A'));
        }

        public static string Vendor(string mac)
        {
            if (string.IsNullOrEmpty(mac) || mac.Length < 8) return null;
            string key = mac.Replace("-", ":").Replace(":", "").Substring(0, 6).ToUpperInvariant();
            string v;
            return OuiMap.TryGetValue(key, out v) ? v : null;
        }
        public static string VendorFromName(string name)
        {
            if (string.IsNullOrEmpty(name)) return null;
            string n = name.ToLowerInvariant();
            foreach (KeyValuePair<string, string> rule in NameRules)
                if (Regex.IsMatch(n, rule.Value)) return rule.Key;
            return null;
        }
    }

    // ---------------- Sprache (DE/EN) ----------------
    internal static class Lang
    {
        public static bool English;
        public static string T(string de, string en) { return English ? en : de; }
        public static string Art(string art)
        {
            if (!English) return art;
            if (art == "Fehler") return "Error";
            if (art == "Warnung") return "Warning";
            if (art == "Hinweis") return "Notice";
            return art;
        }
    }

    // ---------------- Design (dunkel / hell) ----------------
    internal static class Theme
    {
        [System.Runtime.InteropServices.DllImport("dwmapi.dll", PreserveSig = true)]
        private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

        [System.Runtime.InteropServices.DllImport("uxtheme.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        private static extern int SetWindowTheme(IntPtr hwnd, string app, string id);

        public static void ApplyWindow(Form f)
        {
            // Dunkle Titelleiste/Rahmen - Windows-Standard otherwise hell
            if (!f.IsHandleCreated) return;
            try
            {
                IntPtr hwnd = f.Handle;
                int dark = Light ? 0 : 1;
                DwmSetWindowAttribute(hwnd, 20, ref dark, 4);
            }
            catch { }
        }

        // Dunkle Scrollbalken fuer TextBox/DataGridView
        public static void ApplyScroll(params Control[] controls)
        {
            string theme = Light ? "Explorer" : "DarkMode_Explorer";
            foreach (Control c in controls)
                try { SetWindowTheme(c.Handle, theme, null); c.Invalidate(); } catch { }
        }

        public static bool Light;
        public static Color Bg;
        public static Color Card;
        public static Color TextColor;
        public static Color Muted;
        public static Color Accent;
        public static Color Grid;
        public static Color Input;
        public static Color Btn;
        public static Color SelBg;   // stark sichtbare Auswahl in Tabellen/Navigation
        public static Color SelFg;

        public static void Init(bool light)
        {
            Light = light;
            Accent = Color.FromArgb(229, 72, 77);
            if (light)
            {
                Bg = Color.FromArgb(245, 247, 250);
                Card = Color.White;
                TextColor = Color.FromArgb(30, 41, 59);
                Muted = Color.FromArgb(100, 116, 139);
                Grid = Color.FromArgb(220, 225, 232);
                Input = Color.White;
                Btn = Color.FromArgb(240, 244, 248);
                SelBg = Color.FromArgb(38, 110, 196);
                SelFg = Color.White;
            }
            else
            {
                // Dunkeldesign: tiefes Navy, passend zum F?-Icon
                Bg = Color.FromArgb(9, 17, 30);
                Card = Color.FromArgb(17, 29, 48);
                TextColor = Color.FromArgb(232, 240, 252);
                Muted = Color.FromArgb(145, 166, 196);
                Grid = Color.FromArgb(38, 58, 88);
                Input = Color.FromArgb(12, 23, 39);
                Btn = Color.FromArgb(28, 46, 72);
                SelBg = Color.FromArgb(35, 110, 190);
                SelFg = Color.White;
            }
        }

        public static void Apply(Control root)
        {
            root.BackColor = Bg;
            root.ForeColor = TextColor;
            ApplyOne(root);
            foreach (Control c in All(root)) ApplyOne(c);
        }

        public static Color ProtoColor(string proto)
        {
            switch (proto)
            {
                case "TLS": return Color.FromArgb(229, 72, 77);     // rot
                case "HTTP": return Color.FromArgb(210, 153, 34);   // gelb
                case "DNS": return Color.FromArgb(168, 85, 247);    // violett
                case "NTP": return Color.FromArgb(6, 182, 212);     // cyan
                case "UDP": return Color.FromArgb(34, 197, 94);     // gruen
                case "TCP": return Color.FromArgb(59, 130, 246);    // blau
                case "ICMP":
                case "ICMPv6": return Color.FromArgb(249, 115, 22); // orange
                case "DoT":
                case "DoH": return Color.FromArgb(168, 85, 247);    // violett (DNS-Familie)
                case "mDNS": return Color.FromArgb(20, 184, 166);   // tuerkis
                case "SSDP": return Color.FromArgb(217, 119, 6);    // bernstein
                case "QUIC":
                case "STUN": return Color.FromArgb(6, 182, 212);     // cyan
                case "DHCP":
                case "DHCPv6": return Color.FromArgb(234, 179, 8);   // gelb
                case "MQTT": return Color.FromArgb(34, 197, 94);     // gruen
                case "SSH": return Color.FromArgb(59, 130, 246);     // blau
                case "Mail": return Color.FromArgb(168, 85, 247);    // violett
                case "SIP":
                case "LLMNR":
                case "NetBIOS": return Color.FromArgb(20, 184, 166); // tuerkis
                case "WireGuard":
                case "OpenVPN": return Color.FromArgb(100, 116, 139);
                case "IGMP":
                case "ESP":
                case "AH": return Color.FromArgb(249, 115, 22);      // orange
                default: return Color.FromArgb(100, 116, 139);      // grau
            }
        }

        private static IEnumerable<Control> All(Control root)
        {
            foreach (Control child in root.Controls)
            {
                yield return child;
                foreach (Control sub in All(child)) yield return sub;
                // SplitContainer-Panels sind nicht immer in Controls enthalten
                SplitContainer sc = child as SplitContainer;
                if (sc != null)
                {
                    yield return sc.Panel1;
                    foreach (Control sub in All(sc.Panel1)) yield return sub;
                    yield return sc.Panel2;
                    foreach (Control sub in All(sc.Panel2)) yield return sub;
                }
            }
        }

        private static void ApplyOne(Control c)
        {
            if (c is TextBox || c is ComboBox)
            {
                c.BackColor = Input;
                c.ForeColor = TextColor;
            }
            else if (c is DataGridView)
            {
                DataGridView g = (DataGridView)c;
                g.BackgroundColor = Card;
                g.GridColor = Grid;
                g.ForeColor = TextColor;
                g.DefaultCellStyle.BackColor = Card;
                g.DefaultCellStyle.ForeColor = TextColor;
                g.DefaultCellStyle.SelectionBackColor = SelBg;
                g.DefaultCellStyle.SelectionForeColor = SelFg;
                g.ColumnHeadersDefaultCellStyle.BackColor = Card;
                g.ColumnHeadersDefaultCellStyle.ForeColor = TextColor;
                g.ColumnHeadersDefaultCellStyle.Font = new Font("Segoe UI", 9, FontStyle.Bold);
            }
            else if (c is ChartPanel)
            {
                c.BackColor = Card;
                ((ChartPanel)c).Invalidate();
            }
            else if (c is DarkScrollBar)
            {
                c.BackColor = Card;
                c.ForeColor = TextColor;
            }
            else if (c is Label)
            {
                c.ForeColor = (c.Tag as string) == "muted" ? Muted : TextColor;
            }
            else if (c is Button)
            {
                if ((c.Tag as string) != "primary")
                {
                    c.BackColor = Btn;
                    c.ForeColor = TextColor;
                }
            }
            else if (c is CheckBox)
            {
                c.BackColor = Bg;
                c.ForeColor = TextColor;
            }
            else if (c is Panel || c is TableLayoutPanel || c is FlowLayoutPanel || c is TabPage || c is StatusStrip)
            {
                c.BackColor = Card;
                c.ForeColor = TextColor;
            }
            else if (c is TabControl)
            {
                c.BackColor = Bg;
                c.ForeColor = TextColor;
            }
        }
    }

    // ---------------- Zustand ----------------
    internal sealed class CaptureState
    {
        private readonly object sync = new object();
        private readonly Dictionary<string, Flow> flows = new Dictionary<string, Flow>();
        private readonly Dictionary<string, string> names = new Dictionary<string, string>();
        private readonly Dictionary<string, string> macs = new Dictionary<string, string>();
        private readonly Dictionary<string, DevFacts> facts = new Dictionary<string, DevFacts>();
        private readonly Dictionary<string, string> dnsAnswers = new Dictionary<string, string>();
        private readonly Dictionary<int, long> slots = new Dictionary<int, long>();
        private readonly Dictionary<string, Dictionary<int, long>> devSlots = new Dictionary<string, Dictionary<int, long>>();
        private readonly Dictionary<string, int> protos = new Dictionary<string, int>();

        public long TotalPackets;
        public long TotalBytes;
        public double LastTs;
        public int LinkType = 1;
        public bool PayloadEnabled;
        public Action<string, string> Issue;
        private readonly HashSet<string> reportedIssues = new HashSet<string>();
        private string dhcpServerIp;

        public void Reset()
        {
            lock (sync)
            {
                flows.Clear(); slots.Clear(); protos.Clear(); facts.Clear(); dnsAnswers.Clear(); devSlots.Clear();
                TotalPackets = 0; TotalBytes = 0;
            }
        }

        public void SetNames(Dictionary<string, string> n)
        {
            lock (sync) { names.Clear(); foreach (KeyValuePair<string, string> kv in n) names[kv.Key] = kv.Value; }
        }

        public void AddName(string ip, string name)
        {
            lock (sync) { names[ip] = name; }
        }

        public void SetMac(string ip, string mac)
        {
            lock (sync) { macs[ip] = mac; }
        }

        public string[][] NamePairs()
        {
            lock (sync)
            {
                List<string[]> r = new List<string[]>();
                foreach (KeyValuePair<string, string> kv in names)
                    r.Add(new string[] { kv.Key, kv.Value });
                return r.ToArray();
            }
        }

        public void SetMacs(Dictionary<string, string> m)
        {
            lock (sync) { macs.Clear(); foreach (KeyValuePair<string, string> kv in m) macs[kv.Key] = kv.Value; }
        }

        public string MacOf(string ip)
        {
            lock (sync) { string v; return macs.TryGetValue(ip, out v) ? v : null; }
        }

        public DevFacts FactsOf(string ip)
        {
            lock (sync) { DevFacts f; return facts.TryGetValue(ip, out f) ? f : null; }
        }

        public string DnsNameOf(string ip)
        {
            lock (sync) { string v; return dnsAnswers.TryGetValue(ip, out v) ? v : null; }
        }

        public int DnsCount { get { lock (sync) { return dnsAnswers.Count; } } }

        public string[][] MacPairs()
        {
            lock (sync)
            {
                List<string[]> r = new List<string[]>();
                foreach (KeyValuePair<string, string> kv in macs)
                    r.Add(new string[] { kv.Key, kv.Value });
                return r.ToArray();
            }
        }

        public void Add(double ts, byte[] data, int wireLen = 0)
        {
            int len = wireLen > data.Length ? wireLen : data.Length;
            WireInfo e = Tools.ParseEther(data, LinkType);
            if (e != null && Tools.IsBroadcast(e.Dst))
            {
                // Broadcast/Multicast wird nicht als Verbindung gefuehrt, aber pro Geraet gezaehlt
                lock (sync)
                {
                    DevFacts bf;
                    if (!facts.TryGetValue(e.Src, out bf)) { bf = new DevFacts(); facts[e.Src] = bf; }
                    if (Tools.IsMulticast(e.Dst)) { bf.McastPkts++; bf.McastBytes += len; }
                    else { bf.BcastPkts++; bf.BcastBytes += len; }
                    if (e.Proto == 17 && e.Dport == 5353) bf.MdnsPkts++;
                    if (e.Proto == 17 && e.Dport == 1900) bf.SsdpPkts++;
                }
                return;
            }
            if (e == null) return;
            LastTs = ts;
            lock (sync)
            {
                TotalPackets++;
                TotalBytes += len;
                string pn = Tools.ProtoName(e.Proto, e.Sport, e.Dport);
                int c;
                protos.TryGetValue(pn, out c);
                protos[pn] = c + 1;
                string key = e.Src + "|" + e.Dst + "|" + e.Dport + "|" + e.Proto;
                Flow f;
                if (!flows.TryGetValue(key, out f))
                {
                    f = new Flow { Key = key, Src = e.Src, Dst = e.Dst, Dport = e.Dport, Sport = e.Sport, Proto = e.Proto, First = ts };
                    flows[key] = f;
                }
                f.Packets++;
                f.Bytes += len;
                f.Last = ts;
                // Passiv gesammelte Geraete-Hinweise (nur bis zum ersten Treffer pro Geraet)
                DevFacts df;
                if (!facts.TryGetValue(e.Src, out df)) { df = new DevFacts(); facts[e.Src] = df; }
                if (e.Ttl > df.TtlMax) df.TtlMax = e.Ttl;
                if (e.Proto == 17 && (e.Dport == 67 || e.Sport == 67))
                {
                    bool response = e.Sport == 67;
                    string clientIp = response ? e.Dst : e.Src;
                    DevFacts cf;
                    if (!facts.TryGetValue(clientIp, out cf)) { cf = new DevFacts(); facts[clientIp] = cf; }
                    if (!cf.DhcpParsed || !response)
                    {
                        string[] dh = Tools.DhcpFacts(data, e.L4);
                        if (dh != null)
                        {
                            if (dh[0] != null && cf.Hostname == null)
                            {
                                cf.Hostname = dh[0];
                                if (!names.ContainsKey(clientIp) && dh[0].Length > 1) names[clientIp] = dh[0];
                            }
                            if (dh[1] != null) cf.DhcpVendor = dh[1];
                            if (response)
                            {
                                cf.DhcpParsed = true;
                                int t; int.TryParse(dh[2], out t); cf.DhcpType = t;
                                uint l; uint.TryParse(dh[3], out l); if (l > 0) cf.Lease = l;
                                cf.Router = dh[4]; cf.DhcpDns = dh[5]; cf.Domain = dh[6]; cf.ClientId = dh[7];
                                // Zweiter DHCP-Server im Netz ist ein klassisches Konfigurationsproblem
                                if ((t == 2 || t == 5) && Tools.IsPrivate(e.Src))
                                {
                                    if (dhcpServerIp == null) dhcpServerIp = e.Src;
                                    else if (dhcpServerIp != e.Src && Issue != null && reportedIssues.Add("DHCPSRV|" + e.Src))
                                        Issue("Warnung", "Zweiter DHCP-Server im Netz: " + e.Src + " (bisher: " + dhcpServerIp + ")");
                                }
                            }
                        }
                    }
                }
                if (e.Proto == 17 && (e.Dport == 5353 || e.Sport == 5353) && df.MdnsHint == null)
                {
                    string mh = Tools.MdnsHint(data, e.L4);
                    if (mh != null) df.MdnsHint = mh;
                }
                if (e.Proto == 17 && (e.Dport == 1900 || e.Sport == 1900) && df.SsdpHint == null)
                {
                    string sh = Tools.SsdpHint(data, e.L4);
                    if (sh != null) df.SsdpHint = sh;
                }
                // TCP-Status: SYN, SYN-ACK, RST, wiederholte SYNs und Portscans
                if (e.Proto == 6 && e.L4 + 14 <= data.Length)
                {
                    byte flags = data[e.L4 + 13];
                    bool syn = (flags & 0x02) != 0, ack = (flags & 0x10) != 0, rst = (flags & 0x04) != 0;
                    uint seq = (uint)((data[e.L4 + 4] << 24) | (data[e.L4 + 5] << 16) | (data[e.L4 + 6] << 8) | data[e.L4 + 7]);
                    if (syn && !ack)
                    {
                        df.TcpSyn++;
                        if (!f.SynSent) { f.SynSent = true; f.SynSeq = seq; }
                        else if (seq == f.SynSeq) df.TcpSynRetrans++;
                        while (df.PortTimes.Count > 0 && ts - df.PortTimes[0] > 10)
                        {
                            df.Ports.RemoveAt(0); df.PortTimes.RemoveAt(0);
                        }
                        if (!df.Ports.Contains(e.Dport)) { df.Ports.Add(e.Dport); df.PortTimes.Add(ts); }
                        if (df.Ports.Count > 15 && Issue != null && reportedIssues.Add("SCAN|" + e.Src + "|" + (long)(ts / 60)))
                            Issue("Warnung", "Möglicher Portscan von " + e.Src + ": " + df.Ports.Count + " Ports in 10 s");
                    }
                    else if (syn && ack)
                    {
                        DevFacts cdf;
                        if (!facts.TryGetValue(e.Dst, out cdf)) { cdf = new DevFacts(); facts[e.Dst] = cdf; }
                        cdf.TcpSynAck++;
                        Flow rf;
                        string revKey = e.Dst + "|" + e.Src + "|" + e.Sport + "|" + e.Proto;
                        if (flows.TryGetValue(revKey, out rf)) rf.SynAckSeen = true;
                    }
                    else if (rst)
                    {
                        DevFacts rdf = df;
                        if (!Tools.IsPrivate(e.Src) && Tools.IsPrivate(e.Dst))
                        {
                            DevFacts cdf;
                            if (!facts.TryGetValue(e.Dst, out cdf)) { cdf = new DevFacts(); facts[e.Dst] = cdf; }
                            rdf = cdf;
                        }
                        rdf.TcpRst++;
                        if (!f.SynAckSeen && Issue != null && reportedIssues.Add("RST|" + f.Key))
                            Issue("Warnung", "Verbindung abgelehnt (RST): " + f.Dst + ":" + f.Dport);
                    }
                }
                // HTTP: User-Agent aus Anfragen, Statuscode aus Antworten
                if (e.Proto == 6 && (e.Dport == 80 || e.Sport == 80))
                {
                    string[] hf = Tools.HttpFacts(data, e.L4);
                    if (hf != null)
                    {
                        if (hf[0] == "agent" && Tools.IsPrivate(e.Src) && df.Agents.Count < 5)
                        {
                            int n; df.Agents.TryGetValue(hf[1], out n); df.Agents[hf[1]] = n + 1;
                        }
                        else if (hf[0] == "status" && Tools.IsPrivate(e.Dst))
                        {
                            DevFacts cdf;
                            if (!facts.TryGetValue(e.Dst, out cdf)) { cdf = new DevFacts(); facts[e.Dst] = cdf; }
                            int n; cdf.Codes.TryGetValue(hf[1], out n); cdf.Codes[hf[1]] = n + 1;
                            if (hf[1][0] == '5' && Issue != null && reportedIssues.Add("HTTP|" + e.Src + "|" + hf[1]))
                                Issue("Warnung", "HTTP-Fehler " + hf[1] + " von " + e.Src);
                        }
                    }
                }
                // TLS-ClientHello: JA3-Fingerprint nur einmal pro Geraet
                if (e.Proto == 6 && e.Dport == 443 && df.Ja3 == null)
                {
                    string[] tf = Tools.TlsClient(data, e.L4);
                    if (tf != null) { df.Ja3 = tf[0]; df.TlsInfo = tf[1]; }
                }
                // DNS-Antworten merken: IP -> Domain fuer die Namensauflösung
                if (e.Proto == 17 && e.Sport == 53 && dnsAnswers.Count < 2000)
                {
                    string[] dns = Tools.DnsAnswers(data, e.L4);
                    if (dns != null)
                        for (int i = 0; i + 1 < dns.Length; i += 2)
                            if (!dnsAnswers.ContainsKey(dns[i])) dnsAnswers[dns[i]] = dns[i + 1];
                }
                if (f.Info == null)
                {
                    string info = Tools.ExtractInfo(data, e);
                    if (info != null) f.Info = info;
                }
                if (PayloadEnabled)
                {
                    string payload = Tools.ExtractPayload(data, e);
                    if (payload != null && f.Payloads.Count < 24 && !f.Payloads.Contains(payload))
                    {
                        f.Payloads.Add(payload);
                        PayloadFacts pf = Tools.ParsePayloadFacts(data, e) ?? new PayloadFacts();
                        f.Facts.Add(pf);
                        // Geraeteerkennung: Server-Header von Geraeten im Netz merken
                        if (!string.IsNullOrEmpty(pf.Server) && Tools.IsPrivate(e.Src) && string.IsNullOrEmpty(df.HttpServer))
                            df.HttpServer = pf.Server;
                        if (!string.IsNullOrEmpty(pf.Agent) && Tools.IsPrivate(e.Src) && df.Agents.Count < 5)
                        {
                            int an; df.Agents.TryGetValue(pf.Agent, out an); df.Agents[pf.Agent] = an + 1;
                        }
                        if (!string.IsNullOrEmpty(pf.Warnungen) && Issue != null &&
                            reportedIssues.Add("PAYLOAD|" + f.Src + "|" + f.Dst + "|" + pf.Warnungen))
                            Issue("Warnung", pf.Warnungen + " von " + f.Src + " an " + f.Dst);
                    }
                }
                if (Issue != null)
                {
                    string issue = Tools.PacketIssue(data, e);
                    if (issue != null && reportedIssues.Add(issue)) Issue("Warnung", issue);
                }
                int slot = (int)(Math.Floor(ts / 2.0) * 2.0);
                long bytes;
                slots.TryGetValue(slot, out bytes);
                slots[slot] = bytes + data.Length;
                if (slots.Count > 300)
                {
                    int oldest = slots.Keys.Min();
                    while (slots.Count > 300 && slots.ContainsKey(oldest)) { slots.Remove(oldest); oldest++; }
                }
                // Zeitverlauf pro Geraet (fuer das Profil)
                Dictionary<int, long> ds;
                if (!devSlots.TryGetValue(e.Src, out ds)) { ds = new Dictionary<int, long>(); devSlots[e.Src] = ds; }
                long db;
                ds.TryGetValue(slot, out db);
                ds[slot] = db + data.Length;
                if (ds.Count > 300)
                {
                    int dOld = ds.Keys.Min();
                    while (ds.Count > 300 && ds.ContainsKey(dOld)) { ds.Remove(dOld); dOld++; }
                }
            }
        }

        // SYN ohne SYN-ACK nach 12 s einmalig melden
        public void CheckTcpIssues()
        {
            lock (sync)
            {
                // Alte Flows und Meldungs-Merker aufraeumen - sonst wird die App mit der Zeit traerge
                if (flows.Count > 400)
                {
                    List<string> stale = new List<string>();
                    foreach (KeyValuePair<string, Flow> kv in flows)
                        if (LastTs - kv.Value.Last > 600) stale.Add(kv.Key);
                    foreach (string k in stale) flows.Remove(k);
                }
                if (flows.Count > 2000)
                {
                    foreach (Flow f in flows.Values.OrderBy(f => f.Last).Take(flows.Count - 1500).ToList())
                        flows.Remove(f.Key);
                }
                if (reportedIssues.Count > 3000) reportedIssues.Clear();
                foreach (Flow f in flows.Values)
                {
                    if (!f.SynSent || f.SynAckSeen || f.FailReported || LastTs - f.First <= 12) continue;
                    f.FailReported = true;
                    if (Issue != null && reportedIssues.Add("NOACK|" + f.Key))
                        Issue("Warnung", "Verbindung ohne Antwort: " + f.Dst + ":" + f.Dport + " (SYN ohne SYN-ACK)");
                }
            }
        }

        public List<Flow> Snapshot()
        {
            lock (sync) { return flows.Values.OrderByDescending(f => f.Bytes).Take(100).ToList(); }
        }

        public List<Flow> SnapshotAll()
        {
            lock (sync) { return flows.Values.ToList(); }
        }

        public Dictionary<int, long> SlotSnapshot()
        {
            lock (sync) { return new Dictionary<int, long>(slots); }
        }

        public Dictionary<int, long> DeviceSlots(string ip)
        {
            lock (sync)
            {
                Dictionary<int, long> ds;
                return devSlots.TryGetValue(ip, out ds) ? new Dictionary<int, long>(ds) : new Dictionary<int, long>();
            }
        }

        public KeyValuePair<string, int>[] ProtoSnapshot()
        {
            lock (sync) { return protos.OrderByDescending(k => k.Value).ToArray(); }
        }

        public int HostCount()
        {
            lock (sync)
            {
                HashSet<string> h = new HashSet<string>();
                foreach (Flow f in flows.Values)
                {
                    if (Tools.IsPrivate(f.Src)) h.Add(f.Src);
                    if (Tools.IsPrivate(f.Dst)) h.Add(f.Dst);
                }
                return h.Count;
            }
        }

        public int FlowCount { get { lock (sync) { return flows.Count; } } }

        public string NameOf(string ip)
        {
            lock (sync) { string n; return names.TryGetValue(ip, out n) ? n : null; }
        }
    }

    // ---------------- Native Charts (GDI+) ----------------
    internal abstract class ChartPanel : Panel
    {
        protected ChartPanel()
        {
            SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint, true);
            Dock = DockStyle.Fill;
            BackColor = Theme.Card;
        }
    }

    internal sealed class TimeChart : ChartPanel
    {
        public Dictionary<int, long> Data;
        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            Graphics g = e.Graphics;
            g.Clear(BackColor);
            if (Data == null || Data.Count == 0) return;
            List<KeyValuePair<int, long>> d = Data.OrderBy(k => k.Key).ToList();
            if (d.Count > 60) d = d.Skip(d.Count - 60).ToList();
            long max = Math.Max(1, d.Max(k => k.Value));
            float bottom = ClientSize.Height - 20f;
            int chartH = Math.Max(1, ClientSize.Height - 34);
            using (Pen grid = new Pen(Color.FromArgb(45, Theme.Muted.R, Theme.Muted.G, Theme.Muted.B)))
                for (int i = 1; i <= 3; i++)
                {
                    float y = bottom - chartH * i / 4f;
                    g.DrawLine(grid, 0, y, ClientSize.Width, y);
                }
            float stepX = ClientSize.Width / (float)Math.Max(1, d.Count - 1);
            System.Drawing.PointF[] pts = new System.Drawing.PointF[d.Count];
            for (int i = 0; i < d.Count; i++)
                pts[i] = new System.Drawing.PointF(i * stepX, bottom - (float)(d[i].Value / (double)max) * chartH);
            System.Drawing.PointF[] area = new System.Drawing.PointF[d.Count + 2];
            area[0] = new System.Drawing.PointF(0, bottom);
            Array.Copy(pts, 0, area, 1, d.Count);
            area[d.Count + 1] = new System.Drawing.PointF(ClientSize.Width, bottom);
            using (SolidBrush fill = new SolidBrush(Color.FromArgb(60, 59, 130, 246)))
                if (area.Length > 2) g.FillPolygon(fill, area);
            using (Pen line = new Pen(Color.FromArgb(59, 130, 246), 2f))
                if (pts.Length > 1) g.DrawLines(line, pts);
            using (Font f = new Font("Segoe UI", 8))
            using (SolidBrush br = new SolidBrush(Theme.Muted))
            {
                g.DrawString("Spitze: " + Tools.FmtBytes(max) + "/2 s", f, br, ClientSize.Width - 130, 4);
                string a = Tools.TimeText(d[0].Key);
                string b = Tools.TimeText(d[d.Count - 1].Key);
                g.DrawString(a, f, br, 4, ClientSize.Height - 16);
                g.DrawString(b, f, br, ClientSize.Width - 62, ClientSize.Height - 16);
            }
        }
        private static readonly CultureInfo DeCulture = new CultureInfo("de-DE");
    }

    internal sealed class ProtoChart : ChartPanel
    {
        public KeyValuePair<string, int>[] Data;
        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            Graphics g = e.Graphics;
            g.Clear(BackColor);
            if (Data == null || Data.Length == 0) return;
            KeyValuePair<string, int>[] d = Data.Take(6).ToArray();
            int total = d.Sum(k => k.Value);
            if (total <= 0) return;
            float x = 0;
            for (int i = 0; i < d.Length; i++)
            {
                float w = (float)d[i].Value / total * ClientSize.Width;
                using (SolidBrush br = new SolidBrush(Theme.ProtoColor(d[i].Key)))
                    g.FillRectangle(br, x, 12, w, 10);
                x += w;
            }
        }
    }

    // ---------------- Länderflaggen (selbst gezeichnet — Windows zeigt Flaggen-Emoji in Desktop-Apps nicht an) ----------------
    internal static class Flags
    {
        private static readonly Dictionary<string, Bitmap> cache = new Dictionary<string, Bitmap>();

        public static Bitmap Get(string code)
        {
            if (string.IsNullOrEmpty(code) || code.Length != 2) return null;
            code = code.ToUpperInvariant();
            Bitmap bmp;
            if (cache.TryGetValue(code, out bmp)) return bmp;
            bmp = Render(code);
            cache[code] = bmp;
            return bmp;
        }

        private static Bitmap Render(string code)
        {
            Bitmap bmp = new Bitmap(38, 24);
            using (Graphics g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
                Rectangle r = new Rectangle(2, 2, 34, 20);
                DrawFlag(g, r, code);
                // weisser Rahmen um die Flagge
                using (Pen p = new Pen(Color.FromArgb(245, 255, 255, 255), 1.5f))
                    g.DrawRectangle(p, r);
            }
            return bmp;
        }

        private static void FillRc(Graphics g, Rectangle r, string html)
        {
            using (SolidBrush b = new SolidBrush(ColorTranslator.FromHtml(html))) g.FillRectangle(b, r);
        }

        private static void HBand(Graphics g, Rectangle r, params string[] cols)
        {
            float bh = (float)r.Height / cols.Length;
            for (int i = 0; i < cols.Length; i++)
                using (SolidBrush b = new SolidBrush(ColorTranslator.FromHtml(cols[i])))
                    g.FillRectangle(b, r.X, r.Y + i * bh, r.Width, bh + 1);
        }

        private static void VBand(Graphics g, Rectangle r, params string[] cols)
        {
            float bw = (float)r.Width / cols.Length;
            for (int i = 0; i < cols.Length; i++)
                using (SolidBrush b = new SolidBrush(ColorTranslator.FromHtml(cols[i])))
                    g.FillRectangle(b, r.X + i * bw, r.Y, bw + 1, r.Height);
        }

        private static void Dot(Graphics g, Rectangle r, string color, float fx, float fy, float fr)
        {
            using (SolidBrush b = new SolidBrush(ColorTranslator.FromHtml(color)))
                g.FillEllipse(b, r.X + r.Width * fx - r.Width * fr, r.Y + r.Height * fy - r.Width * fr,
                    r.Width * fr * 2f, r.Width * fr * 2f);
        }

        private static void Nordic(Graphics g, Rectangle r, string bg, string outer, string inner)
        {
            FillRc(g, r, bg);
            float cw = Math.Max(4f, r.Height / 3.4f);
            float cx = r.X + r.Width * 0.36f - cw / 2f;
            using (SolidBrush b = new SolidBrush(ColorTranslator.FromHtml(outer)))
            {
                g.FillRectangle(b, cx, r.Y, cw, r.Height);
                g.FillRectangle(b, r.X, r.Y + r.Height / 2f - cw / 2f, r.Width, cw);
            }
            if (!string.IsNullOrEmpty(inner))
            {
                float cw2 = cw * 0.45f;
                using (SolidBrush b = new SolidBrush(ColorTranslator.FromHtml(inner)))
                {
                    g.FillRectangle(b, cx + (cw - cw2) / 2f, r.Y, cw2, r.Height);
                    g.FillRectangle(b, r.X, r.Y + r.Height / 2f - cw2 / 2f, r.Width, cw2);
                }
            }
        }

        private static void Usa(Graphics g, Rectangle r)
        {
            FillRc(g, r, "#FFFFFF");
            using (SolidBrush b = new SolidBrush(ColorTranslator.FromHtml("#B22234")))
                for (int i = 0; i < 13; i += 2)
                    g.FillRectangle(b, r.X, r.Y + i * r.Height / 13f, r.Width, r.Height / 13f + 0.6f);
            using (SolidBrush b = new SolidBrush(ColorTranslator.FromHtml("#3C3B6E")))
                g.FillRectangle(b, r.X, r.Y, r.Width * 0.44f, r.Height * 7f / 13f);
        }

        private static void Uk(Graphics g, Rectangle r)
        {
            FillRc(g, r, "#012169");
            using (Pen pw = new Pen(Color.White, r.Height / 4.5f))
            {
                g.DrawLine(pw, r.X, r.Y, r.Right, r.Bottom);
                g.DrawLine(pw, r.Right, r.Y, r.X, r.Bottom);
            }
            using (Pen pr = new Pen(ColorTranslator.FromHtml("#C8102E"), r.Height / 11f))
            {
                g.DrawLine(pr, r.X, r.Y, r.Right, r.Bottom);
                g.DrawLine(pr, r.Right, r.Y, r.X, r.Bottom);
            }
            using (Pen pw = new Pen(Color.White, r.Height / 2.8f))
            {
                g.DrawLine(pw, r.X + r.Width / 2f, r.Y, r.X + r.Width / 2f, r.Bottom);
                g.DrawLine(pw, r.X, r.Y + r.Height / 2f, r.Right, r.Y + r.Height / 2f);
            }
            using (Pen pr = new Pen(ColorTranslator.FromHtml("#C8102E"), r.Height / 4.8f))
            {
                g.DrawLine(pr, r.X + r.Width / 2f, r.Y, r.X + r.Width / 2f, r.Bottom);
                g.DrawLine(pr, r.X, r.Y + r.Height / 2f, r.Right, r.Y + r.Height / 2f);
            }
        }

        private static void Swiss(Graphics g, Rectangle r)
        {
            FillRc(g, r, "#DA291C");
            float t = Math.Max(4f, r.Height / 5f);
            using (SolidBrush b = new SolidBrush(Color.White))
            {
                g.FillRectangle(b, r.X + r.Width / 2f - t / 2f, r.Y + r.Height * 0.12f, t, r.Height * 0.76f);
                g.FillRectangle(b, r.X + r.Width * 0.14f, r.Y + r.Height / 2f - t / 2f, r.Width * 0.72f, t);
            }
        }

        private static void Diamond(Graphics g, Rectangle r, string color)
        {
            using (SolidBrush b = new SolidBrush(ColorTranslator.FromHtml(color)))
            {
                System.Drawing.PointF[] pts = new System.Drawing.PointF[] {
                    new PointF(r.X + r.Width * 0.5f, r.Y + r.Height * 0.08f),
                    new PointF(r.X + r.Width * 0.92f, r.Y + r.Height * 0.5f),
                    new PointF(r.X + r.Width * 0.5f, r.Y + r.Height * 0.92f),
                    new PointF(r.X + r.Width * 0.08f, r.Y + r.Height * 0.5f) };
                g.FillPolygon(b, pts);
            }
        }

        private static void Cross(Graphics g, Rectangle r, string color)
        {
            using (SolidBrush b = new SolidBrush(ColorTranslator.FromHtml(color)))
            {
                float w = Math.Max(3f, r.Height / 4f);
                g.FillRectangle(b, r.X + r.Width / 2f - w / 2f, r.Y + r.Height * 0.12f, w, r.Height * 0.76f);
                g.FillRectangle(b, r.X + r.Width * 0.16f, r.Y + r.Height / 2f - w / 2f, r.Width * 0.68f, w);
            }
        }

        private static void Triangle(Graphics g, Rectangle r, string color, float fx)
        {
            using (SolidBrush b = new SolidBrush(ColorTranslator.FromHtml(color)))
                g.FillPolygon(b, new System.Drawing.PointF[] {
                    new PointF(r.X + r.Width * fx, r.Y),
                    new PointF(r.X + r.Width * (fx + 0.42f), r.Y + r.Height),
                    new PointF(r.X + r.Width * (fx - 0.42f), r.Y + r.Height) });
        }

        private static void Stars(Graphics g, Rectangle r, string color)
        {
            for (int i = 0; i < 12; i++)
            {
                double a = i * Math.PI / 6.0;
                Dot(g, r, color, 0.5f + (float)(Math.Cos(a) * 0.16), 0.5f + (float)(Math.Sin(a) * 0.22), 0.045f);
            }
        }

        private static void DrawFlag(Graphics g, Rectangle r, string c)
        {
            switch (c)
            {
                // Europa - alle Laender (vereinfacht gezeichnet) plus EU
                case "EU": FillRc(g, r, "#003399"); Stars(g, r, "#FFD100"); return;
                case "AD": VBand(g, r, "#0033A0", "#FFD100", "#DA291C"); Dot(g, r, "#DA291C", 0.5f, 0.5f, 0.13f); return;
                case "AL": FillRc(g, r, "#E41E20"); Dot(g, r, "#151515", 0.5f, 0.48f, 0.2f); return;
                case "AM": HBand(g, r, "#D52B1E", "#0034A9", "#FF9E1B"); return;
                case "AZ": HBand(g, r, "#0099B5", "#CE1126", "#1EB53A"); Dot(g, r, "#FFFFFF", 0.3f, 0.5f, 0.1f); return;
                case "BA": FillRc(g, r, "#002395"); Triangle(g, r, "#FFD100", 0.5f); return;
                case "BY": HBand(g, r, "#CE1126", "#009B3A"); Dot(g, r, "#FFFFFF", 0.13f, 0.5f, 0.07f); return;
                case "CZ": HBand(g, r, "#FFFFFF", "#D7141A"); Triangle(g, r, "#11457E", 0.5f); return;
                case "GE": FillRc(g, r, "#FFFFFF"); Cross(g, r, "#D52B1E"); return;
                case "XK": FillRc(g, r, "#002395"); Diamond(g, r, "#FAD710"); Dot(g, r, "#FAD710", 0.5f, 0.5f, 0.07f); return;
                case "LV": HBand(g, r, "#9E3039", "#FFFFFF", "#9E3039"); return;
                case "LI": HBand(g, r, "#002B7F", "#CE1126"); return;
                case "LT": HBand(g, r, "#FDB913", "#006A44", "#C1272D"); return;
                case "MT": VBand(g, r, "#FFFFFF", "#CF142B"); Cross(g, r, "#CF142B"); return;
                case "MD": VBand(g, r, "#002B7F", "#FAD116", "#CD212A"); Dot(g, r, "#FFCC00", 0.5f, 0.5f, 0.16f); return;
                case "MC": HBand(g, r, "#FFFFFF", "#CE1126"); return;
                case "ME": FillRc(g, r, "#C6363C"); Dot(g, r, "#FFD100", 0.5f, 0.5f, 0.16f); return;
                case "MK": FillRc(g, r, "#D20000"); Dot(g, r, "#FFD100", 0.5f, 0.45f, 0.18f); return;
                case "SM": HBand(g, r, "#FFFFFF", "#002B7F"); Dot(g, r, "#FFFFFF", 0.25f, 0.75f, 0.06f); Dot(g, r, "#FFFFFF", 0.5f, 0.75f, 0.06f); Dot(g, r, "#FFFFFF", 0.75f, 0.75f, 0.06f); return;
                case "RS": HBand(g, r, "#C6363C", "#0C4076", "#FFFFFF"); Dot(g, r, "#FFFFFF", 0.5f, 0.5f, 0.1f); return;
                case "VA": VBand(g, r, "#FFD100", "#FFFFFF"); Dot(g, r, "#002B7F", 0.35f, 0.5f, 0.1f); return;
                case "DE": HBand(g, r, "#000000", "#DD0000", "#FFCE00"); return;
                case "NL": HBand(g, r, "#AE1C28", "#FFFFFF", "#21468B"); return;
                case "RU": HBand(g, r, "#FFFFFF", "#0039A6", "#D52B1E"); return;
                case "AT": HBand(g, r, "#ED2939", "#FFFFFF", "#ED2939"); return;
                case "HU": HBand(g, r, "#CE2939", "#FFFFFF", "#477050"); return;
                case "BG": HBand(g, r, "#FFFFFF", "#00966E", "#D62612"); return;
                case "EE": HBand(g, r, "#0072CE", "#000000", "#FFFFFF"); return;
                case "LU": HBand(g, r, "#ED2939", "#FFFFFF", "#00A1DE"); return;
                case "YE": HBand(g, r, "#CE1126", "#FFFFFF", "#000000"); return;
                case "SI": HBand(g, r, "#FFFFFF", "#005DA4", "#ED1C24"); return;
                case "HR": HBand(g, r, "#FF0000", "#FFFFFF", "#171796"); return;
                case "SK": HBand(g, r, "#FFFFFF", "#0B4EA2", "#EE1C25"); return;
                case "PL": HBand(g, r, "#FFFFFF", "#DC143C"); return;
                case "UA": HBand(g, r, "#005BBB", "#FFD500"); return;
                case "ID": HBand(g, r, "#CE1126", "#FFFFFF"); return;
                case "IN":
                    HBand(g, r, "#FF9933", "#FFFFFF", "#138808");
                    Dot(g, r, "#000080", 0.5f, 0.5f, 0.10f);
                    return;
                case "ES":
                    FillRc(g, r, "#F1BF00");
                    using (SolidBrush b = new SolidBrush(ColorTranslator.FromHtml("#AA151B")))
                    {
                        g.FillRectangle(b, r.X, r.Y, r.Width, r.Height * 0.26f);
                        g.FillRectangle(b, r.X, r.Y + r.Height * 0.74f, r.Width, r.Height * 0.26f);
                    }
                    return;
                case "FR": VBand(g, r, "#0055A4", "#FFFFFF", "#EF4135"); return;
                case "IT": VBand(g, r, "#008C45", "#F4F5F0", "#CD212A"); return;
                case "IE": VBand(g, r, "#169B62", "#FFFFFF", "#FF883E"); return;
                case "BE": VBand(g, r, "#000000", "#FAE042", "#ED2939"); return;
                case "RO": VBand(g, r, "#002B7F", "#FCD116", "#CE1126"); return;
                case "PE": VBand(g, r, "#D91023", "#FFFFFF", "#D91023"); return;
                case "NG": VBand(g, r, "#008751", "#FFFFFF", "#008751"); return;
                case "MX": VBand(g, r, "#006847", "#FFFFFF", "#CE1126"); return;
                case "PT":
                    FillRc(g, r, "#DA291C");
                    using (SolidBrush b = new SolidBrush(ColorTranslator.FromHtml("#046A38")))
                        g.FillRectangle(b, r.X, r.Y, r.Width * 0.4f, r.Height);
                    Dot(g, r, "#FFE900", 0.4f, 0.5f, 0.13f);
                    return;
                case "CA":
                    FillRc(g, r, "#FFFFFF");
                    using (SolidBrush b = new SolidBrush(ColorTranslator.FromHtml("#D80621")))
                    {
                        g.FillRectangle(b, r.X, r.Y, r.Width * 0.26f, r.Height);
                        g.FillRectangle(b, r.Right - r.Width * 0.26f, r.Y, r.Width * 0.26f, r.Height);
                    }
                    Dot(g, r, "#D80621", 0.5f, 0.5f, 0.14f);
                    return;
                case "DK": Nordic(g, r, "#C8102E", "#FFFFFF", null); return;
                case "SE": Nordic(g, r, "#006AA7", "#FECC00", null); return;
                case "NO": Nordic(g, r, "#BA0C2F", "#FFFFFF", "#00205B"); return;
                case "FI": Nordic(g, r, "#FFFFFF", "#002F6C", null); return;
                case "IS": Nordic(g, r, "#02529C", "#FFFFFF", "#DC1E35"); return;
                case "CH": Swiss(g, r); return;
                case "JP": FillRc(g, r, "#FFFFFF"); Dot(g, r, "#BC002D", 0.5f, 0.5f, 0.28f); return;
                case "US": Usa(g, r); return;
                case "GB": Uk(g, r); return;
                case "CN": FillRc(g, r, "#DE2910"); Dot(g, r, "#FFDE00", 0.24f, 0.34f, 0.15f); return;
                case "TR":
                    FillRc(g, r, "#E30A17");
                    Dot(g, r, "#FFFFFF", 0.40f, 0.5f, 0.21f);
                    Dot(g, r, "#E30A17", 0.45f, 0.5f, 0.165f);
                    Dot(g, r, "#FFFFFF", 0.65f, 0.5f, 0.06f);
                    return;
                case "KR":
                    FillRc(g, r, "#FFFFFF");
                    Dot(g, r, "#CD2E3A", 0.5f, 0.44f, 0.20f);
                    Dot(g, r, "#0047A0", 0.5f, 0.57f, 0.20f);
                    return;
                case "BR": FillRc(g, r, "#009C3B"); Diamond(g, r, "#FFDF00"); Dot(g, r, "#002776", 0.5f, 0.5f, 0.18f); return;
                case "AU":
                case "NZ":
                    FillRc(g, r, "#00247D");
                    using (SolidBrush bw = new SolidBrush(Color.White))
                    {
                        g.FillRectangle(bw, r.X, r.Y, r.Width * 0.45f, r.Height * 0.5f);
                        using (SolidBrush br = new SolidBrush(ColorTranslator.FromHtml("#CF142B")))
                        {
                            g.FillRectangle(br, r.X + r.Width * 0.17f, r.Y, r.Width * 0.11f, r.Height * 0.5f);
                            g.FillRectangle(br, r.X, r.Y + r.Height * 0.195f, r.Width * 0.45f, r.Height * 0.11f);
                        }
                    }
                    Dot(g, r, "#FFFFFF", 0.62f, 0.30f, 0.06f);
                    Dot(g, r, "#FFFFFF", 0.78f, 0.55f, 0.06f);
                    Dot(g, r, "#FFFFFF", 0.55f, 0.72f, 0.06f);
                    Dot(g, r, "#FFFFFF", 0.88f, 0.80f, 0.05f);
                    return;
                case "GR":
                    FillRc(g, r, "#0D5EAF");
                    using (SolidBrush b = new SolidBrush(Color.White))
                    {
                        for (int i = 0; i < 5; i++)
                            g.FillRectangle(b, r.X, r.Y + r.Height * (i * 2 + 1) / 9f, r.Width, r.Height / 9f + 0.5f);
                        g.FillRectangle(b, r.X, r.Y, r.Width * 0.37f, r.Height * 0.45f);
                        g.FillRectangle(b, r.X + r.Width * 0.13f, r.Y, r.Width * 0.11f, r.Height * 0.45f);
                        g.FillRectangle(b, r.X, r.Y + r.Height * 0.17f, r.Width * 0.37f, r.Height * 0.11f);
                    }
                    return;
                case "IL":
                    FillRc(g, r, "#FFFFFF");
                    using (SolidBrush b = new SolidBrush(ColorTranslator.FromHtml("#0038B8")))
                    {
                        g.FillRectangle(b, r.X, r.Y + r.Height * 0.12f, r.Width, r.Height * 0.12f);
                        g.FillRectangle(b, r.X, r.Y + r.Height * 0.76f, r.Width, r.Height * 0.12f);
                    }
                    Dot(g, r, "#0038B8", 0.5f, 0.5f, 0.12f);
                    return;
                case "CY":
                    FillRc(g, r, "#FFFFFF");
                    using (SolidBrush b = new SolidBrush(ColorTranslator.FromHtml("#D57800")))
                    {
                        g.FillEllipse(b, r.X + r.Width * 0.30f, r.Y + r.Height * 0.44f, r.Width * 0.37f, r.Height * 0.26f);
                        g.FillEllipse(b, r.X + r.Width * 0.60f, r.Y + r.Height * 0.37f, r.Width * 0.17f, r.Height * 0.12f);
                    }
                    using (SolidBrush b = new SolidBrush(ColorTranslator.FromHtml("#4E9F3D")))
                    {
                        g.FillEllipse(b, r.X + r.Width * 0.25f, r.Y + r.Height * 0.57f, r.Width * 0.18f, r.Height * 0.09f);
                        g.FillEllipse(b, r.X + r.Width * 0.61f, r.Y + r.Height * 0.49f, r.Width * 0.16f, r.Height * 0.08f);
                    }
                    return;
                case "SG":
                    HBand(g, r, "#ED2939", "#FFFFFF");
                    using (SolidBrush b = new SolidBrush(Color.White))
                        g.FillEllipse(b, r.X + 2, r.Y + 2, r.Width * 0.31f, r.Height * 0.38f);
                    using (SolidBrush b = new SolidBrush(ColorTranslator.FromHtml("#ED2939")))
                        g.FillEllipse(b, r.X + 2 + r.Width * 0.10f, r.Y + 2, r.Width * 0.28f, r.Height * 0.38f);
                    Dot(g, r, "#FFFFFF", 0.43f, 0.20f, 0.05f);
                    Dot(g, r, "#FFFFFF", 0.54f, 0.27f, 0.05f);
                    Dot(g, r, "#FFFFFF", 0.54f, 0.13f, 0.05f);
                    Dot(g, r, "#FFFFFF", 0.65f, 0.20f, 0.05f);
                    Dot(g, r, "#FFFFFF", 0.56f, 0.39f, 0.05f);
                    return;
                case "SA":
                    FillRc(g, r, "#006C35");
                    using (SolidBrush b = new SolidBrush(Color.White))
                        g.FillRectangle(b, r.X + r.Width * 0.18f, r.Y + r.Height * 0.44f, r.Width * 0.64f, Math.Max(2f, r.Height * 0.09f));
                    return;
                default:
                    using (System.Drawing.Drawing2D.LinearGradientBrush lb = new System.Drawing.Drawing2D.LinearGradientBrush(
                        r, Color.FromArgb(82, 104, 138), Color.FromArgb(52, 68, 96), 60f))
                        g.FillRectangle(lb, r);
                    using (Font f = new Font("Segoe UI", 8, FontStyle.Bold))
                    using (StringFormat sf = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center })
                    using (SolidBrush tb = new SolidBrush(Color.FromArgb(235, 240, 250)))
                        g.DrawString(c, f, tb, new RectangleF(r.X, r.Y - 1, r.Width, r.Height), sf);
                    return;
            }
        }
    }

    // ---------------- Eigener dunkler Scrollbalken (Windows-Pinsel ignorieren das Theme) ----------------
    internal sealed class DarkScrollBar : Control
    {
        private int min = 0, max = 0, val = 0;
        private bool dragging;
        private int dragStartY, dragStartValue;

        public event EventHandler ValueChanged;

        public DarkScrollBar()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.Selectable, true);
            Width = 10;
            BackColor = Theme.Card;
        }

        public int Minimum
        {
            get { return min; }
            set { min = value; if (val < min) val = min; Invalidate(); }
        }

        public int Maximum
        {
            get { return max; }
            set { max = Math.Max(min, value); if (val > max) val = max; Invalidate(); }
        }

        public int Value
        {
            get { return val; }
            set
            {
                int v = Math.Max(min, Math.Min(max, value));
                if (v == val) return;
                val = v;
                Invalidate();
                if (ValueChanged != null) ValueChanged(this, EventArgs.Empty);
            }
        }

        private int Arrow { get { return 10; } }

        private int TrackTop { get { return Arrow + 2; } }

        private int TrackHeight { get { return Math.Max(1, Height - 2 * Arrow - 4); } }

        private int ThumbHeight
        {
            get
            {
                int range = Math.Max(1, max - min + 1);
                return Math.Max(12, Math.Min(TrackHeight, TrackHeight / range));
            }
        }

        private int ThumbY
        {
            get
            {
                int range = Math.Max(1, max - min);
                return TrackTop + (int)((val - min) / (double)range * (TrackHeight - ThumbHeight));
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            Graphics g = e.Graphics;
            g.Clear(BackColor);
            using (SolidBrush arrow = new SolidBrush(Theme.Muted))
            using (SolidBrush track = new SolidBrush(Color.FromArgb(45, Theme.Muted.R, Theme.Muted.G, Theme.Muted.B)))
            using (SolidBrush thumb = new SolidBrush(Theme.Muted))
            {
                g.FillRectangle(track, 2, TrackTop, Width - 4, TrackHeight);
                g.FillRectangle(thumb, 2, ThumbY, Width - 4, ThumbHeight);
                System.Drawing.PointF[] up = {
                    new PointF(Width / 2f, 3), new PointF(Width / 2f - 3, 8), new PointF(Width / 2f + 3, 8) };
                System.Drawing.PointF[] down = {
                    new PointF(Width / 2f, Height - 3), new PointF(Width / 2f - 3, Height - 8), new PointF(Width / 2f + 3, Height - 8) };
                g.FillPolygon(arrow, up);
                g.FillPolygon(arrow, down);
            }
        }

        private void Step(int delta) { Value = val + delta; }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            base.OnMouseDown(e);
            if (e.Y < Arrow) { Step(-1); return; }
            if (e.Y > Height - Arrow) { Step(1); return; }
            if (e.Y >= ThumbY && e.Y <= ThumbY + ThumbHeight)
            {
                dragging = true;
                dragStartY = e.Y;
                dragStartValue = val;
            }
            else Step(e.Y < ThumbY ? -Math.Max(1, ThumbHeight / 8) : Math.Max(1, ThumbHeight / 8));
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            if (!dragging) return;
            int pixels = e.Y - dragStartY;
            int perPixel = Math.Max(1, max - min) / Math.Max(1, TrackHeight - ThumbHeight + 1);
            Value = dragStartValue + pixels / Math.Max(1, perPixel);
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);
            dragging = false;
        }

        protected override void OnMouseWheel(MouseEventArgs e)
        {
            base.OnMouseWheel(e);
            Step(e.Delta > 0 ? -3 : 3);
        }
    }

    // ---------------- Geraeteprofil (Doppelklick auf ein Geraet) ----------------
    internal sealed class ProfileForm : Form
    {
        private readonly MainForm owner;
        private readonly TextBox facts;
        private readonly DataGridView grid;
        private readonly TimeChart timeline = new TimeChart();
        private readonly System.Windows.Forms.Timer tick;
        private readonly List<Action> langActions = new List<Action>();
        private Label head, sub;
        private Label zielLabel;
        private FlowLayoutPanel protoRow, pfTools;
        private SplitContainer profileSplit;
        public int SplitDistance { get { return profileSplit != null ? profileSplit.SplitterDistance : 340; } }
        private TextBox pfSearch;
        private Button pfExport;
        private Label exportPathLabel;
        private readonly ToolTip exportTip = new ToolTip();
        private List<string[]> lastProfileRows = new List<string[]>();
        private string lastProtoKey;
        private DarkScrollBar gridBar;
        private bool gridBarSyncing;
        private readonly ContextMenuStrip menu;
        private readonly ToolStripMenuItem searchItem, openItem, copyItem;
        private string lastFacts;

        [System.Runtime.InteropServices.DllImport("user32.dll")]
        private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

        public string Ip;

        public ProfileForm(MainForm owner, string ip)
        {
            this.owner = owner;
            Ip = ip;
            Text = "Geräteprofil";
            Icon = owner.Icon;
            BackColor = Theme.Bg;
            ForeColor = Theme.TextColor;
            Font = new Font("Segoe UI", 9);
            Rectangle b = owner.ProfileBounds;
            if (b.Width > 300 && b.Height > 200 && Screen.AllScreens.Any(sc => sc.Bounds.IntersectsWith(b)))
            {
                StartPosition = FormStartPosition.Manual;
                Bounds = new Rectangle(b.X, b.Y, Math.Max(b.Width, 600), Math.Max(b.Height, 400));
            }
            else
            {
                StartPosition = FormStartPosition.CenterParent;
                Size = new Size(980, 820);
            }
            WindowState = FormWindowState.Maximized;   // Standard: maximiert
            MinimumSize = new Size(600, 400);
            ResizeEnd += delegate
            {
                owner.SaveProfileBounds(WindowState == FormWindowState.Normal ? Bounds : RestoreBounds);
            };
            FormClosing += delegate
            {
                tick.Stop();
                owner.SaveProfileBounds(WindowState == FormWindowState.Normal ? Bounds : RestoreBounds);
                owner.ForgetProfile(this);
            };

            head = new Label
            {
                Text = Lang.T("Gerätedetails (live, passiv ermittelt)", "Device details (live, passive)"), Dock = DockStyle.Top, Height = 26,
                BackColor = Theme.Bg, ForeColor = Theme.TextColor,
                Font = new Font("Segoe UI", 10, FontStyle.Bold), Padding = new Padding(8, 4, 0, 0)
            };
            facts = new TextBox
            {
                Multiline = true, ReadOnly = true, Dock = DockStyle.Fill,
                ScrollBars = ScrollBars.Vertical, BackColor = Theme.Input, ForeColor = Theme.TextColor,
                Font = new Font("Consolas", 10.5f), BorderStyle = BorderStyle.None, WordWrap = false
            };
            sub = new Label
            {
                Text = Lang.T("Alle Ziele (nach Datenvolumen) · Rechtsklick: IP suchen / öffnen",
                              "All destinations (by volume) · Right-click: search / open IP"),
                Dock = DockStyle.Top, Height = 24,
                BackColor = Theme.Bg, ForeColor = Theme.Muted, Padding = new Padding(8, 4, 0, 0)
            };
            zielLabel = new Label
            {
                Text = Lang.T("Verbindungsziele: 0", "Destinations: 0"), Dock = DockStyle.Top, Height = 22,
                BackColor = Theme.Bg, ForeColor = Theme.Muted,
                Font = new Font("Segoe UI", 9, FontStyle.Bold), Padding = new Padding(8, 3, 0, 0)
            };
            protoRow = new FlowLayoutPanel
            {
                Dock = DockStyle.Top, Height = 28, WrapContents = false, BackColor = Theme.Bg,
                Padding = new Padding(6, 2, 0, 0), Margin = Padding.Empty
            };
            grid = new DataGridView
            {
                Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, AllowUserToDeleteRows = false,
                ScrollBars = ScrollBars.None,
                RowHeadersVisible = false, AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
                BackgroundColor = Theme.Card, GridColor = Theme.Grid, ForeColor = Theme.TextColor,
                EnableHeadersVisualStyles = false, SelectionMode = DataGridViewSelectionMode.FullRowSelect
            };
            grid.DefaultCellStyle.BackColor = Theme.Card;
            grid.DefaultCellStyle.ForeColor = Theme.TextColor;
            grid.ColumnHeadersDefaultCellStyle.BackColor = Theme.Card;
            grid.ColumnHeadersDefaultCellStyle.ForeColor = Theme.TextColor;
            grid.ColumnHeadersDefaultCellStyle.Font = new Font("Segoe UI", 9, FontStyle.Bold);
            grid.Columns.Add("Ziel", Lang.T("Ziel", "Destination"));
            grid.Columns.Add("IP", Lang.T("Ziel-IP", "Destination IP"));
            grid.Columns.Add("Kategorie", Lang.T("Kategorie", "Category"));
            grid.Columns.Add("Protokoll", Lang.T("Protokoll", "Protocol"));
            grid.Columns.Add("Upload", Lang.T("↑ Upload", "↑ Upload"));
            grid.Columns.Add("Download", Lang.T("↓ Download", "↓ Download"));
            grid.Columns.Add("Pakete", Lang.T("Pakete", "Packets"));
            grid.Columns.Add("Land", Lang.T("Land", "Country"));
            grid.Columns.Add("Zuletzt", Lang.T("Zuletzt", "Last"));
            grid.Columns.Add("HatName", "HatName");
            grid.Columns[9].Visible = false;
            int[] widths = { 0, 150, 150, 110, 100, 100, 85, 75, 155 };
            grid.AllowUserToResizeColumns = true;
            grid.AllowUserToResizeRows = false;
            for (int i = 1; i <= 8; i++)
            {
                grid.Columns[i].AutoSizeMode = DataGridViewAutoSizeColumnMode.None;
                grid.Columns[i].Width = widths[i];
            }
            searchItem = new ToolStripMenuItem(Lang.T("IP im Browser suchen", "Search IP in browser"));
            openItem = new ToolStripMenuItem(Lang.T("Website http://IP öffnen", "Open http://IP"));
            copyItem = new ToolStripMenuItem(Lang.T("IP kopieren", "Copy IP"));
            menu = new ContextMenuStrip();
            menu.BackColor = Theme.Card;
            menu.ForeColor = Theme.TextColor;
            menu.Items.Add(searchItem);
            menu.Items.Add(openItem);
            menu.Items.Add(copyItem);
            grid.ContextMenuStrip = menu;
            grid.CellMouseDown += delegate(object sender, DataGridViewCellMouseEventArgs e)
            {
                if (e.Button != MouseButtons.Right || e.RowIndex < 0) return;
                grid.CurrentCell = grid[e.ColumnIndex, e.RowIndex];
            };
            menu.Opening += delegate(object sender, System.ComponentModel.CancelEventArgs e)
            {
                DataGridViewRow row = grid.CurrentRow;
                if (row == null || row.Index < 0) { e.Cancel = true; return; }
                string tip = row.Cells[1].Value as string;
                if (string.IsNullOrEmpty(tip)) { e.Cancel = true; return; }
                string hatName = row.Cells[9].Value as string;
                searchItem.Text = hatName == "0"
                    ? Lang.T("Unbekannte IP suchen: ", "Search unknown IP: ") + tip
                    : Lang.T("IP suchen: ", "Search IP: ") + tip;
                searchItem.Tag = tip;
                openItem.Tag = tip;
                copyItem.Tag = tip;
            };
            searchItem.Click += delegate(object sender, EventArgs e)
            {
                string tip = searchItem.Tag as string;
                if (tip == null) return;
                try { System.Diagnostics.Process.Start(Tools.SearchUrl.Replace("{0}", Uri.EscapeDataString(tip))); }
                catch { }
            };
            openItem.Click += delegate(object sender, EventArgs e)
            {
                string tip = openItem.Tag as string;
                if (tip == null) return;
                try { System.Diagnostics.Process.Start("http://" + (tip.Contains(":") ? "[" + tip + "]" : tip)); }
                catch { }
            };
            copyItem.Click += delegate(object sender, EventArgs e)
            {
                string tip = copyItem.Tag as string;
                if (tip != null) Clipboard.SetText(tip);
            };
            langActions.Add(delegate
            {
                grid.Columns[0].HeaderText = Lang.T("Ziel", "Destination");
                grid.Columns[1].HeaderText = Lang.T("Ziel-IP", "Destination IP");
                grid.Columns[2].HeaderText = Lang.T("Kategorie", "Category");
                grid.Columns[3].HeaderText = Lang.T("Protokoll", "Protocol");
                grid.Columns[4].HeaderText = Lang.T("↑ Upload", "↑ Upload");
                grid.Columns[5].HeaderText = Lang.T("↓ Download", "↓ Download");
                grid.Columns[6].HeaderText = Lang.T("Pakete", "Packets");
                grid.Columns[7].HeaderText = Lang.T("Land", "Country");
                grid.Columns[8].HeaderText = Lang.T("Zuletzt", "Last");
                head.Text = Lang.T("Gerätedetails (live, passiv ermittelt)", "Device details (live, passive)");
                sub.Text = Lang.T("Alle Ziele (nach Datenvolumen) · Rechtsklick: IP suchen / öffnen",
                                  "All destinations (by volume) · Right-click: search / open IP");
                copyItem.Text = Lang.T("IP kopieren", "Copy IP");
            });
            timeline.Dock = DockStyle.Top;
            timeline.Height = 60;
            grid.CellPainting += delegate(object sender, DataGridViewCellPaintingEventArgs e)
            {
                if (e.ColumnIndex != 7 || e.RowIndex < 0) return;
                string cc = e.Value as string;
                if (string.IsNullOrEmpty(cc) || cc == "–") return;
                Bitmap fl = Flags.Get(cc);
                if (fl == null) return;
                e.PaintBackground(e.ClipBounds, (e.State & DataGridViewElementStates.Selected) != DataGridViewElementStates.None);
                e.Graphics.DrawImage(fl, e.CellBounds.X + 3, e.CellBounds.Y + (e.CellBounds.Height - fl.Height) / 2);
                using (SolidBrush tb = new SolidBrush(e.CellStyle.ForeColor))
                using (StringFormat sf = new StringFormat { LineAlignment = StringAlignment.Center })
                    e.Graphics.DrawString(cc, e.CellStyle.Font, tb, e.CellBounds.X + 43, e.CellBounds.Y + e.CellBounds.Height / 2f, sf);
                e.Handled = true;
            };
            pfTools = new FlowLayoutPanel
            {
                Dock = DockStyle.Top, Height = 30, WrapContents = false, BackColor = Theme.Bg,
                Padding = new Padding(6, 2, 0, 0), Margin = Padding.Empty
            };
            Label pfLab = new Label { Text = Lang.T("Suche:", "Search:"), Width = 52, Height = 23,
                ForeColor = Theme.Muted, Font = new Font("Segoe UI", 9), TextAlign = ContentAlignment.MiddleLeft,
                Margin = new Padding(2, 2, 4, 0) };
            pfSearch = new TextBox { Width = 200, Height = 22, BackColor = Theme.Input, ForeColor = Theme.TextColor,
                Font = new Font("Segoe UI", 9), Margin = new Padding(0, 1, 6, 0) };
            pfSearch.TextChanged += delegate { RefreshData(); };
            pfExport = new Button { Text = Lang.T("Verbindungen exportieren", "Export connections"),
                FlatStyle = FlatStyle.Flat, Height = 24, Width = 190,
                BackColor = Theme.Btn, ForeColor = Theme.TextColor, Margin = new Padding(0, 1, 6, 0) };
            pfExport.Click += delegate
            {
                List<string[]> rows = FilteredProfileRows();
                string path = owner.ExportProfileConnections(Ip, rows);
                exportPathLabel.Text = (path != null ? Lang.T("Export gespeichert: ", "Export saved: ") + path :
                    Lang.T("Export fehlgeschlagen", "Export failed"));
                if (path != null) exportTip.SetToolTip(exportPathLabel, path);
            };
            exportPathLabel = new Label
            {
                Text = "", Dock = DockStyle.Top, Height = 20, BackColor = Theme.Bg,
                ForeColor = Theme.Muted, Font = new Font("Segoe UI", 8.5f),
                AutoEllipsis = true, AutoSize = false, Padding = new Padding(8, 2, 0, 0)
            };
            pfTools.Controls.Add(pfLab);
            pfTools.Controls.Add(pfSearch);
            pfTools.Controls.Add(pfExport);
            langActions.Add(delegate
            {
                pfLab.Text = Lang.T("Suche:", "Search:");
                pfExport.Text = Lang.T("Verbindungen exportieren", "Export connections");
            });
            gridBar = new DarkScrollBar
            {
                Dock = DockStyle.Right, Width = 10, BackColor = Theme.Card, ForeColor = Theme.TextColor, Visible = false
            };
            gridBar.ValueChanged += delegate
            {
                if (gridBarSyncing) return;
                gridBarSyncing = true;
                try { grid.FirstDisplayedScrollingRowIndex = gridBar.Value; } catch { }
                gridBarSyncing = false;
            };
            grid.MouseWheel += delegate(object sender, MouseEventArgs e)
            {
                int step = e.Delta > 0 ? -3 : 3;
                int max = Math.Max(0, grid.Rows.Count - Math.Max(1, grid.DisplayedRowCount(true)));
                int cur = grid.FirstDisplayedScrollingRowIndex >= 0 ? grid.FirstDisplayedScrollingRowIndex : 0;
                int next = Math.Max(0, Math.Min(max, cur + step));
                try { grid.FirstDisplayedScrollingRowIndex = next; } catch { }
                gridBarSyncing = true;
                try { gridBar.Value = Math.Min(next, gridBar.Maximum); } catch { }
                gridBarSyncing = false;
            };
            Panel gridPanel = new Panel { Dock = DockStyle.Fill };
            gridPanel.Controls.Add(grid);
            gridPanel.Controls.Add(gridBar);
            // Kompakte Werkzeugleiste direkt unter den Geraetedetails
            Panel pfLower = new Panel { Dock = DockStyle.Top, Height = 184, BackColor = Theme.Bg };
            pfLower.Controls.Add(zielLabel);
            pfLower.Controls.Add(sub);
            pfLower.Controls.Add(protoRow);
            pfLower.Controls.Add(timeline);
            pfLower.Controls.Add(exportPathLabel);
            pfLower.Controls.Add(pfTools);
            Panel topPanel = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Bg };
            topPanel.Controls.Add(facts);
            topPanel.Controls.Add(pfLower);
            profileSplit = new SplitContainer
            {
                Dock = DockStyle.Fill,
                BackColor = Theme.Card,
                Orientation = Orientation.Horizontal,
                SplitterDistance = Math.Max(120, Math.Min(owner.ProfileSplit, 700)),
                Panel1MinSize = 120,
                Panel2MinSize = 120
            };
            profileSplit.Panel1.BackColor = Theme.Bg;
            profileSplit.Panel2.BackColor = Theme.Bg;
            profileSplit.Panel1.Controls.Add(topPanel);
            profileSplit.Panel2.Controls.Add(gridPanel);
            profileSplit.SplitterMoved += delegate { owner.QueueLayoutSave(); };
            Controls.Add(profileSplit);
            Controls.Add(head);
            tick = new System.Windows.Forms.Timer { Interval = 1000 };
            tick.Tick += delegate { RefreshData(); };
            Load += delegate { Theme.ApplyWindow(this); Theme.ApplyScroll(facts, grid); RefreshData(); tick.Start(); };
        }

        private void SyncGridBar()
        {
            if (gridBarSyncing) return;
            gridBarSyncing = true;
            try
            {
                int visible = Math.Max(1, grid.DisplayedRowCount(true));
                gridBar.Maximum = Math.Max(0, grid.RowCount - visible);
                gridBar.Visible = gridBar.Maximum > 0;
                if (grid.FirstDisplayedScrollingRowIndex >= 0)
                    gridBar.Value = Math.Min(grid.FirstDisplayedScrollingRowIndex, gridBar.Maximum);
            }
            catch { }
            gridBarSyncing = false;
        }

        private List<string[]> FilteredProfileRows()
        {
            string term = pfSearch != null ? pfSearch.Text.Trim() : "";
            if (term.Length == 0) return lastProfileRows;
            List<string[]> res = new List<string[]>();
            foreach (string[] r in lastProfileRows)
            {
                bool hit = false;
                foreach (string c in r)
                    if (c != null && c.IndexOf(term, StringComparison.OrdinalIgnoreCase) >= 0) { hit = true; break; }
                if (hit) res.Add(r);
            }
            return res;
        }

        public void RefreshData()
        {
            if (!IsHandleCreated) return;
            List<string[]> rows;
            string text = owner.CollectProfile(Ip, out rows);
            lastProfileRows = rows;
            rows = FilteredProfileRows();
            text = text.Replace("\r\n", "\n").Replace("\n", "\r\n");   // TextBox braucht CRLF
            if (text != lastFacts)
            {
                if (facts.IsHandleCreated) SendMessage(facts.Handle, 0x000B, IntPtr.Zero, IntPtr.Zero); // WM_SETREDRAW aus
                facts.Text = text;
                if (facts.IsHandleCreated)
                {
                    SendMessage(facts.Handle, 0x000B, (IntPtr)1, IntPtr.Zero);
                    facts.Invalidate();
                }
                lastFacts = text;
            }
            string zt = Lang.T("Verbindungsziele", "Destinations") + ": " + rows.Count;
            if (zielLabel.Text != zt) zielLabel.Text = zt;
            // Protokollfarben wie im Hauptfenster - Anzahl der Ziele je Protokoll
            Dictionary<string, int> pc = new Dictionary<string, int>();
            foreach (string[] r in rows)
            {
                string pn = r[3];
                int n; pc.TryGetValue(pn, out n); pc[pn] = n + 1;
            }
            string pkey = string.Join("|", pc.OrderByDescending(k => k.Value).Select(k => k.Key + ":" + k.Value).ToArray());
            if (pkey != lastProtoKey)
            {
                lastProtoKey = pkey;
                protoRow.SuspendLayout();
                protoRow.Controls.Clear();
                foreach (KeyValuePair<string, int> kv in pc.OrderByDescending(k => k.Value).Take(8))
                {
                    Label sq = new Label { Width = 9, Height = 9, BackColor = Theme.ProtoColor(kv.Key), Margin = new Padding(6, 5, 3, 0) };
                    Label lb = new Label { AutoSize = true, Text = kv.Key + "  " + kv.Value,
                        ForeColor = Theme.TextColor, Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
                        Margin = new Padding(0, 3, 8, 0) };
                    protoRow.Controls.Add(sq);
                    protoRow.Controls.Add(lb);
                }
                protoRow.ResumeLayout();
            }
            timeline.Data = owner.DeviceSlots(Ip);
            timeline.Invalidate();

            // Gleiche Ziele: nur Zellwerte ändern -> Auswahl und Scrollposition bleiben
            bool gleich = grid.Rows.Count == rows.Count;
            if (gleich)
                for (int i = 0; i < rows.Count; i++)
                    if ((grid.Rows[i].Cells[0].Value as string) != rows[i][0] ||
                        (grid.Rows[i].Cells[1].Value as string) != rows[i][1]) { gleich = false; break; }
            if (gleich)
            {
                for (int i = 0; i < rows.Count; i++)
                    for (int c = 0; c < grid.Columns.Count; c++)
                    {
                        string v = rows[i][c];
                        if ((grid.Rows[i].Cells[c].Value as string) != v) grid.Rows[i].Cells[c].Value = v;
                    }
                for (int i = 0; i < rows.Count && i < grid.Rows.Count; i++)
                    grid.Rows[i].Cells[3].Style.ForeColor = Theme.ProtoColor(rows[i][3]);
                return;
            }

            // Neue Ziele: Auswahl und Scrollposition merken und wiederherstellen
            string selKey = null;
            if (grid.CurrentRow != null && grid.CurrentRow.Index >= 0 && grid.CurrentRow.Index < grid.Rows.Count)
                selKey = grid.Rows[grid.CurrentRow.Index].Cells[1].Value as string;
            int scroll = grid.FirstDisplayedScrollingRowIndex;
            grid.SuspendLayout();
            grid.Rows.Clear();
            int selRow = -1;
            foreach (string[] r in rows)
            {
                int row = grid.Rows.Add(r);
                if (selKey != null && selRow < 0 && r[1] == selKey) selRow = row;
            }
            if (selRow >= 0)
                try { grid.CurrentCell = grid.Rows[selRow].Cells[0]; grid.Rows[selRow].Selected = true; } catch { }
            for (int i = 0; i < rows.Count && i < grid.Rows.Count; i++)
                grid.Rows[i].Cells[3].Style.ForeColor = Theme.ProtoColor(rows[i][3]);
            if (scroll >= 0 && grid.Rows.Count > 0)
                try { grid.FirstDisplayedScrollingRowIndex = Math.Min(scroll, grid.Rows.Count - 1); } catch { }
            grid.ResumeLayout();
            SyncGridBar();
        }

        public void ApplyTheme()
        {
            Theme.ApplyWindow(this);
            BackColor = Theme.Bg;
            ForeColor = Theme.TextColor;
            facts.BackColor = Theme.Input;
            facts.ForeColor = Theme.TextColor;
            exportPathLabel.BackColor = Theme.Bg;
            exportPathLabel.ForeColor = Theme.Muted;
            if (profileSplit != null)
            {
                profileSplit.BackColor = Theme.Card;
                profileSplit.Panel1.BackColor = Theme.Bg;
                profileSplit.Panel2.BackColor = Theme.Bg;
            }
            grid.BackgroundColor = Theme.Card;
            grid.GridColor = Theme.Grid;
            grid.ForeColor = Theme.TextColor;
            grid.DefaultCellStyle.BackColor = Theme.Card;
            grid.DefaultCellStyle.ForeColor = Theme.TextColor;
            grid.ColumnHeadersDefaultCellStyle.BackColor = Theme.Card;
            grid.ColumnHeadersDefaultCellStyle.ForeColor = Theme.TextColor;
            menu.BackColor = Theme.Card;
            menu.ForeColor = Theme.TextColor;
            foreach (Control c in Controls)
            {
                if (c is Label) { c.BackColor = Theme.Bg; c.ForeColor = Theme.TextColor; }
                else if (c is Button) { c.BackColor = Theme.Btn; c.ForeColor = Theme.TextColor; }
            }
            protoRow.BackColor = Theme.Bg;
            lastProtoKey = null;
            if (IsHandleCreated) RefreshData();   // Protokollfarben und Ziele neu aufbauen
            grid.Invalidate();
            gridBar.BackColor = Theme.Card;
            gridBar.ForeColor = Theme.TextColor;
            gridBar.Invalidate();
            timeline.BackColor = Theme.Card;
            timeline.Invalidate();
            Theme.ApplyScroll(facts, grid);
        }

        public void ApplyLanguage()
        {
            foreach (Action a in langActions) a();
            lastFacts = null;
            RefreshData();
        }
    }

    // ---------------- Hauptfenster ----------------
    internal sealed class MainForm : Form
    {
        private static readonly CultureInfo De = new CultureInfo("de-DE");

        private readonly CaptureState state = new CaptureState();
        private TextBox txtBox, txtUser, txtPw;
        private CheckBox chkLight;
        private CheckBox chkLang;
        private readonly List<Action> langActions = new List<Action>();
        private ComboBox cmbIface;
        private Button btnStart;
        private System.Windows.Forms.Timer blinkTimer;
        private bool blinkOn;
        private Label kPkt, kBytes, kFlows, kHosts, kRate;
        private TimeChart timeChart;
        private ProtoChart protoChart;
        private DataGridView dgFlows, dgDevs;
        private DataGridView dgIssues;
        private TextBox issueDetail;
        private TabPage logTab;
        private readonly List<string[]> issues = new List<string[]>();
        private readonly List<string[]> boxEvents = new List<string[]>();   // Ereignisse aus der FRITZBox
        private Panel boxEventsTab;
        private DataGridView dgBoxEvents;
        private TextBox boxEventSearch;
        private TextBox boxEventDetail;
        private DateTime lastBoxEventsFetch = DateTime.MinValue;
        private Label dnsLabel;
        private readonly HashSet<string> dnsNotice = new HashSet<string>();
        private readonly Dictionary<string, string> seenMac = new Dictionary<string, string>();
        private ProfileForm profileForm;
        private string profileLastIp;
        private long profileLastBytes;
        private double profileLastTicks;
        private TabControl mainTabs;
        private DarkScrollBar flowBar, devBar;
        private bool syncingScroll;
        private Label lblBoxCompact;
        private TextBox txtLog;
        private Label statusLabel;
        private ToolTip statusTip;
        private System.Windows.Forms.Timer uiTimer;
        private System.Windows.Forms.Timer searchTimer;
        private Thread worker;
        private HttpWebRequest captureReq;
        private volatile bool stopping;
        private bool diagnosed;
        private string currentSid;
        private string logPath;
        private string settingsPath;
        private System.Windows.Forms.Timer retryTimer;
        private int blockSeconds;
        private bool autoRetried;
        private string devicesPath;
        private readonly object devicesLock = new object();
        private string knownDevicesPath; // nur noch fuer die Migration alter Dateien
        private string geoCachePath;
        private string namesPath;        // nur noch fuer die Migration
        private string macsPath;         // nur noch fuer die Migration
        private readonly HashSet<string> knownDevices = new HashSet<string>();
        private readonly HashSet<string> ownIps = new HashSet<string>();   // dieser Rechner
        private readonly Dictionary<string, string> geoCache = new Dictionary<string, string>();
        private string flowFilter;
        private string flowSearch = "";
        private int flowSortCol = -1, devSortCol = -1;
        private bool flowSortAsc = true, devSortAsc = true;
        private CheckBox chkGeo;
        private CheckBox chkPayload;
        private CheckBox chkNotify;
        private NotifyIcon trayIcon;
        private bool notifyEnabled = false;
        private DateTime lastBalloon;
        private int heldIssues;
        private Panel issuesTab;               // Probleme-Seite im Analysen-Fenster
        private Form analyseForm;              // Extrafenster: Probleme + Payload
        private Form fbForm;                   // Extrafenster: Ereignisse, TR-064, Mitschnitt-Button
        private Panel fbPages;
        private Button[] fbNav;
        private int fbPage;
        private Panel analysePages;            // Container fuer Probleme + Payload
        private Button[] analyseNav;
        private int analysePage;
        private Rectangle savedAnalyseBounds = Rectangle.Empty;
        private Panel analysePayloadTab;
        private DataGridView dgPayload;
        private TextBox payloadDetail;
        private TextBox payloadSearch;
        private TextBox issueSearch;
        private Label issuesExportPath, payloadExportPath, eventsExportPath, tr064ExportPath;
        private Panel tr064Tab;
        private TextBox tr064Search, tr064View;
        private DataGridView dgTr064Devices;
        private SplitContainer tr064Split;
        private int[] savedTr064Widths = new int[0];
        private int savedTr064Height = 190;
        private int tr064SortCol = -1;
        private SortOrder tr064SortDir = SortOrder.Ascending;
        private System.Windows.Forms.Timer layoutSaveTimer;
        private readonly List<string[]> tr064Rows = new List<string[]>();
        private readonly Dictionary<string, string> wlanCache = new Dictionary<string, string>();
        private DateTime lastWlanFetch = DateTime.MinValue;
        private string selectedPayloadKey;
        private bool payloadSyncing;
        private Button btnClearFilter;
        private Label kUp, kDown;
        private Label[] pctLabels;
        private static readonly string[] PctNames = { "TLS", "TCP", "UDP", "DNS", "HTTP", "NTP", "ICMP", "ICMPv6" };
        private string publicIp;
        private long lastUpBytes, lastDownBytes;
        private string upRateText = "0 B/s", downRateText = "0 B/s";
        private bool geoEnabled = false;
        private bool payloadEnabled = false;
        private bool vendorEnabled = true;
        private bool connecting;
        private bool upnpUnavailable;
        private bool firstDeviceCheck = true;
        private DateTime lastGeoRequest = DateTime.MinValue;
        private int geoInFlight;   // hoechstens zwei parallele RIPEstat-Abfragen
        private readonly Dictionary<string, DateTime> geoPending = new Dictionary<string, DateTime>();
        private readonly Dictionary<string, DateTime> arpTried = new Dictionary<string, DateTime>();
        private DateTime lastArpTry = DateTime.MinValue;
        private readonly Dictionary<string, DateTime> dnsTried = new Dictionary<string, DateTime>();
        private DateTime lastDnsTry = DateTime.MinValue;
        private Rectangle savedBounds = Rectangle.Empty;
        private Rectangle savedProfileBounds = Rectangle.Empty;
        private int savedProfileSplit = 340;
        private volatile bool tr064Loading;
        private bool savedMaximized = true;
        public Rectangle ProfileBounds { get { return savedProfileBounds; } }
        public int ProfileSplit { get { return savedProfileSplit; } }
        public void SaveProfileBounds(Rectangle r) { savedProfileBounds = r; SaveSettings(); }
        private string savedBox = "http://fritzbox.local";
        private string savedIface = "";
        private int savedSnaplen = 64;
        private string savedCaptureFilter = "";
        private string boxModel = "";
        private readonly Dictionary<string, string[]> ifacesByModel = new Dictionary<string, string[]>();
        private string savedUser = "";

        public MainForm()
        {
            string dir = AppDomain.CurrentDomain.BaseDirectory;
            string dataDir = Path.Combine(dir, Environment.MachineName);
            try { Directory.CreateDirectory(dataDir); } catch { dataDir = dir; }
            // Vorhandene Dateien einmalig in den Rechner-Ordner verschieben
            foreach (string f in new string[] { "settings.txt", "theme.txt", "known_devices.txt",
                                                "geo_cache.txt", "device_names.txt", "device_macs.txt", "FBLM_monitor.log" })
            {
                try
                {
                    string oldFile = Path.Combine(dir, f), newFile = Path.Combine(dataDir, f);
                    if (File.Exists(oldFile) && !File.Exists(newFile)) File.Move(oldFile, newFile);
                }
                catch { }
            }
            settingsPath = Path.Combine(dataDir, "settings.txt");
            knownDevicesPath = Path.Combine(dataDir, "known_devices.txt");
            geoCachePath = Path.Combine(dataDir, "geo_cache.txt");
            namesPath = Path.Combine(dataDir, "device_names.txt");
            macsPath = Path.Combine(dataDir, "device_macs.txt");
            devicesPath = Path.Combine(dataDir, "fb_devices.txt");
            MigrateDeviceFiles();
            LoadDevices();
            LoadSettings();
            state.PayloadEnabled = payloadEnabled;
            state.Issue = delegate(string art, string text) { AddIssue(art, text); };
            Theme.Init(File.Exists(settingsPath) ? File.ReadAllText(settingsPath).Contains("theme=light") : true);
            Text = "FBLM";
            StartPosition = FormStartPosition.CenterScreen;
            Size = new Size(1300, 880);
            BackColor = Theme.Bg;
            ForeColor = Theme.TextColor;
            Font = new Font("Segoe UI", 9);
            logPath = Path.Combine(Path.GetDirectoryName(settingsPath), "FBLM_monitor.log");
            try
            {
                string oldLog = Path.Combine(Path.GetDirectoryName(settingsPath), "fritz_monitor.log");
                if (File.Exists(oldLog) && !File.Exists(logPath)) File.Move(oldLog, logPath);
            }
            catch { }
            try
            {
                foreach (IPAddress a in Dns.GetHostAddresses(Environment.MachineName))
                    if (a.AddressFamily == AddressFamily.InterNetwork && Tools.IsPrivate(a.ToString()))
                        ownIps.Add(a.ToString());
            }
            catch { }
            try { foreach (string l in File.ReadAllLines(geoCachePath)) { string[] p = l.Split('='); if (p.Length == 2) geoCache[p[0]] = p[1]; } } catch { }
            BuildUi();
            ApplyTheme();
            // Icon aus der EXE/des ico ins Fenster (Titelleiste oben links)
            try { Icon = new Icon(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "fb_live_monitor.ico")); }
            catch { try { Icon = System.Drawing.Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { } }
            // Benachrichtigungen: Symbol im Infobereich, Sprechblasen/Toasts bei neuen Problemen
            trayIcon = new NotifyIcon
            {
                Icon = Icon ?? SystemIcons.Application,
                Text = "FB-Live-Monitor",
                Visible = notifyEnabled
            };
            ContextMenuStrip trayMenu = new ContextMenuStrip();
            ToolStripMenuItem miShow = new ToolStripMenuItem(Lang.T("Anzeigen", "Show"));
            ToolStripMenuItem miQuit = new ToolStripMenuItem(Lang.T("Beenden", "Quit"));
            miShow.Click += delegate { ShowFromTray(); };
            miQuit.Click += delegate { Close(); };
            trayMenu.Items.Add(miShow);
            trayMenu.Items.Add(new ToolStripSeparator());
            trayMenu.Items.Add(miQuit);
            trayIcon.ContextMenuStrip = trayMenu;
            langActions.Add(delegate { miShow.Text = Lang.T("Anzeigen", "Show"); miQuit.Text = Lang.T("Beenden", "Quit"); });
            trayIcon.Click += delegate { ShowFromTray(); };
            trayIcon.BalloonTipClicked += delegate { ShowFromTray(); };
            // Fokus aufs Passwortfeld erst, wenn das Fenster gezeigt wird
            // (im BuildUi ist die Control-Hierarchie noch nicht eingehaengt)
            Resize += delegate { FitTabs(); };
            Shown += delegate
            {
                ActiveControl = txtPw;
                ApplyWindowTheme();
                FitTabs();
                try { SetWindowTheme(mainTabs.Handle, "", ""); mainTabs.Invalidate(); } catch { }
                try { SetWindowTheme(cmbIface.Handle, "", ""); cmbIface.Invalidate(); } catch { }
                ApplyScrollTheme();
                FillIssuesGrid();
                foreach (Control cc in new Control[] { chkLight, chkGeo, chkPayload, chkNotify })
                {
                    cc.BackColor = Theme.Bg;
                    cc.ForeColor = Theme.TextColor;
                    cc.Invalidate();
                }
            };
            if (savedBounds.Width > 300 && savedBounds.Height > 200 &&
                Screen.AllScreens.Any(s => s.Bounds.IntersectsWith(savedBounds)))
            {
                StartPosition = FormStartPosition.Manual;
                Bounds = savedBounds;
                if (savedMaximized) WindowState = FormWindowState.Maximized;
            }
            else if (savedMaximized) WindowState = FormWindowState.Maximized;
            retryTimer = new System.Windows.Forms.Timer();
            retryTimer.Tick += delegate
            {
                retryTimer.Stop();
                StartCapture();
            };
            uiTimer = new System.Windows.Forms.Timer();
            uiTimer.Interval = 1000;
            uiTimer.Tick += UiTick;
            searchTimer = new System.Windows.Forms.Timer { Interval = 220 };
            searchTimer.Tick += delegate { searchTimer.Stop(); UiTick(this, EventArgs.Empty); };
            FormClosing += delegate
            {
                SaveSettings(); StopCapture();
                if (retryTimer != null) retryTimer.Stop();
                if (trayIcon != null) { trayIcon.Visible = false; trayIcon.Dispose(); }
            };
            Log("Bereit. Box-Passwort eingeben und Enter drücken.");
            AutoDetectBox();
            UpdateTitle();
        }

        private void LoadSettings()
        {
            try
            {
                if (!File.Exists(settingsPath))
                {
                    // Migration der alten theme.txt
                    string old = Path.Combine(Path.GetDirectoryName(settingsPath), "theme.txt");
                    if (File.Exists(old) && File.ReadAllText(old).Trim().Equals("light", StringComparison.OrdinalIgnoreCase))
                        File.WriteAllText(settingsPath, "theme=light" + Environment.NewLine);
                    return;
                }
                foreach (string line in File.ReadAllLines(settingsPath))
                {
                    int i = line.IndexOf('=');
                    if (i < 1) continue;
                    string k = line.Substring(0, i).Trim();
                    string v = line.Substring(i + 1).Trim();
                    if (k == "theme") { /* in Constructor via Textinhalt */ }
                    else if (k == "geo") bool.TryParse(v, out geoEnabled);
                    else if (k == "payload") bool.TryParse(v, out payloadEnabled);
                    else if (k == "notify") bool.TryParse(v, out notifyEnabled);
                    else if (k == "box" && v.Length > 0) savedBox = v;
                    else if (k == "user") savedUser = v;
                    else if (k == "iface") savedIface = v;
                    else if (k == "snaplen") { int s; if (int.TryParse(v, out s) && s >= 40 && s <= 1600) savedSnaplen = s; }
                    else if (k == "capturefilter") savedCaptureFilter = v;
                    else if (k.StartsWith("ifaces_", StringComparison.OrdinalIgnoreCase))
                        ifacesByModel[k] = v.Split('|').Where(x => x.Length > 0).ToArray();
                    else if (k == "window")
                    {
                        string[] p = v.Split(';');
                        int x, y, w, h;
                        if (p.Length == 4 && int.TryParse(p[0], out x) && int.TryParse(p[1], out y) &&
                            int.TryParse(p[2], out w) && int.TryParse(p[3], out h)) savedBounds = new Rectangle(x, y, w, h);
                    }
                    else if (k == "maximized") bool.TryParse(v, out savedMaximized);
                    else if (k == "lang") Lang.English = v.Equals("en", StringComparison.OrdinalIgnoreCase);
                    else if (k == "profile")
                    {
                        string[] p = v.Split(';');
                        int x, y, w, h;
                        if (p.Length == 4 && int.TryParse(p[0], out x) && int.TryParse(p[1], out y) &&
                            int.TryParse(p[2], out w) && int.TryParse(p[3], out h)) savedProfileBounds = new Rectangle(x, y, w, h);
                    }
                    else if (k == "analyse")
                    {
                        string[] p = v.Split(';');
                        int x, y, w, h;
                        if (p.Length == 4 && int.TryParse(p[0], out x) && int.TryParse(p[1], out y) &&
                            int.TryParse(p[2], out w) && int.TryParse(p[3], out h)) savedAnalyseBounds = new Rectangle(x, y, w, h);
                    }
                    else if (k == "profilesplit") { int h; if (int.TryParse(v, out h)) savedProfileSplit = h; }
                    else if (k == "tr064height") { int h; if (int.TryParse(v, out h)) savedTr064Height = h; }
                    else if (k == "tr064cols")
                        savedTr064Widths = v.Split('|').Select(x => { int w; return int.TryParse(x, out w) ? w : 0; }).ToArray();
                    else if (k == "tr064sort")
                    {
                        string[] p = v.Split(';');
                        int c;
                        if (p.Length == 2 && int.TryParse(p[0], out c))
                        {
                            tr064SortCol = c;
                            tr064SortDir = p[1].Equals("Descending", StringComparison.OrdinalIgnoreCase) ?
                                SortOrder.Descending : SortOrder.Ascending;
                        }
                    }
                }
            }
            catch { }
        }

        private static string NormModel(string s)
        {
            return Regex.Replace(s ?? "", "[^A-Za-z0-9]", "").ToLowerInvariant();
        }

        private string ModelKey()
        {
            return string.IsNullOrEmpty(boxModel) ? "" : "ifaces_" + Regex.Replace(boxModel, "[^A-Za-z0-9]", "_");
        }

        private void SaveSettings()
        {
            try
            {
                Rectangle r = WindowState == FormWindowState.Normal ? Bounds : RestoreBounds;
                List<string> lines = new List<string>
                {
                    "theme=" + (Theme.Light ? "light" : "dark"),
                    "geo=" + geoEnabled,
                    "payload=" + payloadEnabled,
                    "notify=" + notifyEnabled,
                    "box=" + txtBox.Text.Trim(),
                    "user=" + txtUser.Text.Trim(),
                    "iface=" + (cmbIface != null && cmbIface.SelectedItem != null ? cmbIface.SelectedItem.ToString() : savedIface),
                    "snaplen=" + savedSnaplen,
                    "capturefilter=" + savedCaptureFilter,
                    "window=" + r.X + ";" + r.Y + ";" + r.Width + ";" + r.Height,
                    "maximized=" + (WindowState == FormWindowState.Maximized),
                    "lang=" + (Lang.English ? "en" : "de"),
                    "profile=" + savedProfileBounds.X + ";" + savedProfileBounds.Y + ";" +
                                savedProfileBounds.Width + ";" + savedProfileBounds.Height,
                    "analyse=" + savedAnalyseBounds.X + ";" + savedAnalyseBounds.Y + ";" +
                                savedAnalyseBounds.Width + ";" + savedAnalyseBounds.Height,
                    "profilesplit=" + Math.Max(120,
                        profileForm != null && !profileForm.IsDisposed ? profileForm.SplitDistance : savedProfileSplit),
                    "tr064height=" + Math.Max(100,
                        tr064Split != null ? tr064Split.SplitterDistance : savedTr064Height),
                    "tr064cols=" + (dgTr064Devices != null
                        ? string.Join("|", dgTr064Devices.Columns.Cast<DataGridViewColumn>()
                              .Select(c => c.Width.ToString()).ToArray()) : ""),
                    "tr064sort=" + tr064SortCol + ";" + tr064SortDir
                };
                if (!string.IsNullOrEmpty(boxModel) && cmbIface != null && cmbIface.Items.Count > 0)
                {
                    lines.RemoveAll(x => x.StartsWith("ifaces_", StringComparison.OrdinalIgnoreCase) &&
                        NormModel(x.Substring(0, x.IndexOf('=')).Replace("ifaces_", "")) == NormModel(boxModel));
                    lines.Add(ModelKey() + "=" + string.Join("|", cmbIface.Items.Cast<object>().Select(x => x.ToString()).ToArray()));
                }
                foreach (KeyValuePair<string, string[]> kv in ifacesByModel)
                    if (!lines.Any(x => x.StartsWith(kv.Key + "=", StringComparison.OrdinalIgnoreCase)) &&
                        NormModel(kv.Key.Replace("ifaces_", "")) != NormModel(boxModel))
                        lines.Add(kv.Key + "=" + string.Join("|", kv.Value));
                File.WriteAllLines(settingsPath, lines.ToArray());
            }
            catch { }
        }

        // Layout der Geraetetabelle gebuendelt speichern (nicht bei jedem Mauspixel)
        public void QueueLayoutSave()
        {
            if (layoutSaveTimer == null)
            {
                layoutSaveTimer = new System.Windows.Forms.Timer { Interval = 600 };
                layoutSaveTimer.Tick += delegate { layoutSaveTimer.Stop(); SaveSettings(); };
            }
            layoutSaveTimer.Start();
        }

        // Geraetedaten: eine Datei statt drei - [Names], [Macs], [Known]
        private static void ReadPairs(string path, Dictionary<string, string> into)
        {
            try
            {
                foreach (string l in File.ReadAllLines(path))
                {
                    int i = l.IndexOf('=');
                    if (i > 0) into[l.Substring(0, i).Trim()] = l.Substring(i + 1).Trim();
                }
            }
            catch { }
        }

        private void WriteDevices(Dictionary<string, string> names, Dictionary<string, string> macs, IEnumerable<string> known)
        {
            List<string> lines = new List<string>();
            lines.Add("; FB-Live-Monitor - Geraetedaten (automatisch)");
            lines.Add("[Names]");
            foreach (KeyValuePair<string, string> kv in names) lines.Add(kv.Key + "=" + kv.Value);
            lines.Add("");
            lines.Add("[Macs]");
            foreach (KeyValuePair<string, string> kv in macs) lines.Add(kv.Key + "=" + kv.Value);
            lines.Add("");
            lines.Add("[Known]");
            foreach (string ip in known) lines.Add(ip);
            File.WriteAllLines(devicesPath, lines.ToArray());
        }

        private void LoadDevices()
        {
            Dictionary<string, string> names = new Dictionary<string, string>();
            Dictionary<string, string> macs = new Dictionary<string, string>();
            HashSet<string> known = new HashSet<string>();
            try
            {
                string section = "";
                foreach (string line in File.ReadAllLines(devicesPath))
                {
                    string l = line.Trim();
                    if (l.Length == 0 || l.StartsWith(";") || l.StartsWith("#")) continue;
                    if (l == "[Names]") { section = "n"; continue; }
                    if (l == "[Macs]") { section = "m"; continue; }
                    if (l == "[Known]") { section = "k"; continue; }
                    int i = l.IndexOf('=');
                    if (section == "n" && i > 0) names[l.Substring(0, i).Trim()] = l.Substring(i + 1).Trim();
                    else if (section == "m" && i > 0) macs[l.Substring(0, i).Trim()] = l.Substring(i + 1).Trim();
                    else if (section == "k") known.Add(l);
                }
            }
            catch { }
            state.SetNames(names);
            state.SetMacs(macs);
            knownDevices.Clear();
            foreach (string ip in known) knownDevices.Add(ip);
        }

        private void MigrateDeviceFiles()
        {
            try
            {
                if (File.Exists(devicesPath)) return;
                Dictionary<string, string> names = new Dictionary<string, string>();
                Dictionary<string, string> macs = new Dictionary<string, string>();
                HashSet<string> known = new HashSet<string>();
                ReadPairs(namesPath, names);
                ReadPairs(macsPath, macs);
                foreach (string l in File.ReadAllLines(knownDevicesPath)) if (l.Trim().Length > 0) known.Add(l.Trim());
                if (names.Count == 0 && macs.Count == 0 && known.Count == 0) return;
                WriteDevices(names, macs, known);
                try { File.Delete(namesPath); } catch { }
                try { File.Delete(macsPath); } catch { }
                try { File.Delete(knownDevicesPath); } catch { }
            }
            catch { }
        }

        private void SaveDevices()
        {
            try
            {
                Dictionary<string, string> names = new Dictionary<string, string>();
                Dictionary<string, string> macs = new Dictionary<string, string>();
                foreach (string[] kv in state.NamePairs()) names[kv[0]] = kv[1];
                foreach (string[] kv in state.MacPairs()) macs[kv[0]] = kv[1];
                lock (devicesLock) WriteDevices(names, macs, knownDevices);
            }
            catch { }
        }

        private void SaveNames() { SaveDevices(); }

        private void SaveMacs() { SaveDevices(); }

        private void BuildUi()
        {
            TableLayoutPanel root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.ColumnCount = 1;
            root.RowCount = 3;
            root.Padding = new Padding(12);
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 104));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 58));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            Controls.Add(root);

            // Steuerleiste
            FlowLayoutPanel bar = new FlowLayoutPanel();
            bar.Dock = DockStyle.Fill;
            bar.WrapContents = false;   // eine Zeile, kein Umbuch
            bar.AutoScroll = false;     // KEIN Scrollbalken (der 'Laufbalken')
            txtBox = new TextBox { Text = savedBox, Width = 180, BackColor = Theme.Input, ForeColor = Theme.TextColor };
            txtUser = new TextBox { Text = savedUser, Width = 110, BackColor = Theme.Input, ForeColor = Theme.TextColor };
            txtPw = new TextBox { Width = 150, UseSystemPasswordChar = true, BackColor = Theme.Input, ForeColor = Theme.TextColor };
            txtPw.KeyDown += delegate(object sender, KeyEventArgs ke)
            {
                if (ke.KeyCode == Keys.Enter) { ke.SuppressKeyPress = true; autoRetried = false; StartCapture(); }
            };
            txtUser.KeyDown += delegate(object sender, KeyEventArgs ke)
            {
                if (ke.KeyCode == Keys.Enter) { ke.SuppressKeyPress = true; autoRetried = false; StartCapture(); }
            };
            cmbIface = new ComboBox { Width = 178, DropDownStyle = ComboBoxStyle.DropDownList, FlatStyle = FlatStyle.Flat, BackColor = Theme.Input, ForeColor = Theme.TextColor };
            foreach (string c in new[] { "1-lan0", "2-0", "0-internet", "3-1", "2-avm-wg", "1-lan" }) cmbIface.Items.Add(c);
            if (savedIface.Length > 0 && cmbIface.Items.Contains(savedIface)) cmbIface.SelectedItem = savedIface;
            else cmbIface.SelectedIndex = 0;
            cmbIface.SelectedIndexChanged += delegate
            {
                savedIface = cmbIface.SelectedItem != null ? cmbIface.SelectedItem.ToString() : "";
                SaveSettings();
            };
            btnStart = new Button { Width = 88, Height = 26, FlatStyle = FlatStyle.Flat, Margin = new Padding(6, 13, 0, 0) };
            SetText(btnStart, "Start", "Start");
            ToolTip startTip = new ToolTip();
            SetTip(startTip, btnStart, "Startet/stoppt den Live-Mitschnitt. Enter im Passwortfeld startet ebenfalls.",
                                       "Starts/stops the live capture. Enter in the password field also starts it.");
            btnStart.Click += delegate
            {
                if (btnStart.Text == "Live") StopCapture();
                else { autoRetried = false; StartCapture(); }
            };
            blinkTimer = new System.Windows.Forms.Timer { Interval = 800 };
            blinkTimer.Tick += delegate
            {
                blinkOn = !blinkOn;
                btnStart.BackColor = blinkOn ? Color.FromArgb(58, 148, 88) : Color.FromArgb(49, 128, 77);
            };
            chkLight = new CheckBox { Checked = Theme.Light, AutoSize = false, Width = 60, FlatStyle = FlatStyle.Flat, BackColor = Theme.Bg, ForeColor = Theme.TextColor, Height = 22, Margin = new Padding(2, 2, 2, 2) };
            SetText(chkLight, "Hell", "Light");
            ToolTip lightTip = new ToolTip();
            SetTip(lightTip, chkLight, "Helles / dunkles Design umschalten", "Switch between light and dark theme");
            chkLight.CheckedChanged += delegate
            {
                Theme.Init(chkLight.Checked);
                ApplyTheme();
                ApplyScrollTheme();
                SaveSettings();
            };
            chkGeo = new CheckBox { AutoSize = false, Width = 66, Checked = geoEnabled, FlatStyle = FlatStyle.Flat, BackColor = Theme.Bg, ForeColor = Theme.TextColor, Height = 22, Margin = new Padding(2, 2, 2, 2) };
            SetText(chkGeo, "GeoIP", "GeoIP");
            ToolTip geoTip = new ToolTip();
            SetTip(geoTip, chkGeo, "Fragt zu öffentlichen Ziel-IPs den Ländercode ab (RIPEstat, EU/HTTPS). Nur die Ziel-IP geht an den Dienst; Ergebnisse werden lokal gecacht.",
                                    "Looks up country codes for public destination IPs (RIPEstat, EU/HTTPS). Only the target IP goes to the service; results are cached locally.");
            chkGeo.CheckedChanged += delegate { geoEnabled = chkGeo.Checked; SaveSettings(); };
            chkPayload = new CheckBox { AutoSize = false, Width = 72, Checked = payloadEnabled, FlatStyle = FlatStyle.Flat, BackColor = Theme.Bg, ForeColor = Theme.TextColor, Height = 22, Margin = new Padding(2, 2, 2, 2) };
            SetText(chkPayload, "Payload", "Payload");
            ToolTip payloadTip = new ToolTip();
            SetTip(payloadTip, chkPayload, "Klartext-Inhalte von DNS, HTTP, MQTT und NTP anzeigen (standardmäßig aus). Cookies, Tokens und Passwörter werden entfernt; es wird nichts geloggt.",
                                          "Show plain-text DNS, HTTP, MQTT and NTP content (off by default). Cookies, tokens and passwords are removed; nothing is logged.");
            chkPayload.CheckedChanged += delegate
            {
                payloadEnabled = chkPayload.Checked;
                state.PayloadEnabled = payloadEnabled;
                SaveSettings();
                UiTick(this, EventArgs.Empty);
            };
            chkNotify = new CheckBox { AutoSize = false, Width = 66, Checked = notifyEnabled, FlatStyle = FlatStyle.Flat, BackColor = Theme.Bg, ForeColor = Theme.TextColor, Height = 22, Margin = new Padding(2, 2, 2, 2) };
            SetText(chkNotify, "Melden", "Notify");
            ToolTip notifyTip = new ToolTip();
            SetTip(notifyTip, chkNotify, "Zeigt neue Probleme zusätzlich als Windows-Benachrichtigung neben der Uhr - auch bei minimiertem Fenster. Klick auf die Meldung öffnet das Analysen-Fenster.",
                                          "Shows new issues additionally as a Windows notification near the clock - even when minimized. Clicking it opens the analysis window.");
            chkNotify.CheckedChanged += delegate
            {
                notifyEnabled = chkNotify.Checked;
                if (trayIcon != null) trayIcon.Visible = notifyEnabled;
                SaveSettings();
            };
            AddField(bar, "FB", "FB", txtBox);
            AddField(bar, "Benutzer", "User", txtUser);
            AddField(bar, "Passwort", "Password", txtPw);
            Panel ifaceWrap = new Panel { Width = 200, Height = 23 };
            cmbIface.Dock = DockStyle.Fill;   // Systempfeil liegt unter der Blende
            Button ifaceArrow = new Button
            {
                Text = "▼", Width = 22, Height = 23, Location = new Point(178, 0),
                FlatStyle = FlatStyle.Flat, BackColor = Theme.Btn, ForeColor = Theme.TextColor, Margin = Padding.Empty
            };
            ifaceArrow.Click += delegate { cmbIface.DroppedDown = true; };
            ifaceWrap.Controls.Add(cmbIface);
            ifaceWrap.Controls.Add(ifaceArrow);
            ifaceArrow.BringToFront();
            AddField(bar, "Schnittstelle", "Interface", ifaceWrap);
            bar.Controls.Add(btnStart);
            // FB: Mitschnitt-Seite der Box im Browser oeffnen (mit SID = schon angemeldet)
            Button btnFbWeb = new Button
            {
                Text = "FB", Width = 48, Height = 26, FlatStyle = FlatStyle.Flat,
                Margin = new Padding(6, 13, 0, 0), BackColor = Theme.Btn, ForeColor = Theme.TextColor
            };
            ToolTip fbTip = new ToolTip();
            btnFbWeb.Click += delegate { ShowFbWindow(-1); };
            SetTip(fbTip, btnFbWeb, "Öffnet ein maximiertes Fenster mit FB-Ereignissen, TR-064 und einem Button für den Mitschnitt im Browser.",
                                    "Opens a maximized window with box events, TR-064 and a button for the capture in the browser.");
            bar.Controls.Add(btnFbWeb);
            Button btnInfo = new Button
            {
                Text = "Info", Width = 48, Height = 26, FlatStyle = FlatStyle.Flat,
                Margin = new Padding(10, 13, 0, 0), BackColor = Theme.Btn, ForeColor = Theme.TextColor
            };
            btnInfo.Click += delegate { ShowHelp(); };
            // Start/FB/Info + schmaler Analysen-Button darunter in einer Gruppe
            Panel btnWrap = new Panel { Width = 202, Height = 68, Margin = Padding.Empty, BackColor = Theme.Bg };
            bar.Controls.Remove(btnStart);
            bar.Controls.Remove(btnFbWeb);
            bar.Controls.Remove(btnInfo);
            btnStart.Location = new Point(6, 5);
            btnInfo.Location = new Point(100, 5);
            btnFbWeb.Location = new Point(100, 36);
            btnStart.Margin = btnFbWeb.Margin = btnInfo.Margin = Padding.Empty;
            Button btnAnalyse = new Button
            {
                Text = "Analysen", Width = 88, Height = 26, Location = new Point(6, 36),
                FlatStyle = FlatStyle.Flat, BackColor = Theme.Btn, ForeColor = Theme.TextColor,
                Font = new Font("Segoe UI", 8.5f)
            };
            SetText(btnAnalyse, "Analysen", "Analysis");
            btnAnalyse.Click += delegate { OpenAnalyse(-1); };
            btnWrap.Controls.Add(btnAnalyse);
            btnWrap.Controls.Add(btnStart);
            btnWrap.Controls.Add(btnFbWeb);
            btnWrap.Controls.Add(btnInfo);
            bar.Controls.Add(btnWrap);
            bar.Controls.SetChildIndex(btnWrap, 4);
            ToolTip analyseTip = new ToolTip();
            SetTip(analyseTip, btnAnalyse, "Probleme und Payload ausführlich im eigenen Fenster öffnen.",
                                         "Open issues and payload in detail in a separate window.");
            ToolTip ifaceTip = new ToolTip();
            SetTip(ifaceTip, cmbIface, "Standard 'all' erfasst auch WLAN-Clients; 'lan0' nur LAN-Buchsen. Die letzte Wahl wird als Favorit in settings.txt gespeichert.",
                                       "Default 'all' also captures Wi-Fi clients; 'lan0' only LAN ports. The last choice is saved as a favourite in settings.txt.");
            SetTip(ifaceTip, txtPw, "Enter startet den Mitschnitt direkt.", "Enter starts the capture directly.");
            // Sprache: DE/EN
            chkLang = new CheckBox { Checked = Lang.English, Text = "EN", AutoSize = false, Width = 52, FlatStyle = FlatStyle.Flat,
                BackColor = Theme.Bg, ForeColor = Theme.TextColor, Height = 22, Margin = new Padding(2, 2, 2, 2) };
            ToolTip langTip = new ToolTip();
            SetTip(langTip, chkLang, "Englische Oberfläche aktivieren", "Use English interface");
            chkLang.CheckedChanged += delegate
            {
                Lang.English = chkLang.Checked;
                ApplyLanguage();
                SaveSettings();
            };
            // Fünf Optionen in zwei Zeilen direkt neben den Buttons
            Panel opts = new Panel
            {
                Width = 240, Height = 50, BackColor = Theme.Card, Margin = new Padding(6, 4, 0, 0)
            };
            FlowLayoutPanel optRow2 = new FlowLayoutPanel
            {
                Dock = DockStyle.Top, Height = 24, WrapContents = false, BackColor = Theme.Card,
                Padding = new Padding(2, 0, 0, 0), Margin = Padding.Empty
            };
            optRow2.Controls.Add(chkGeo);
            optRow2.Controls.Add(chkPayload);
            optRow2.Controls.Add(chkNotify);
            FlowLayoutPanel optRow1 = new FlowLayoutPanel
            {
                Dock = DockStyle.Top, Height = 24, WrapContents = false, BackColor = Theme.Card,
                Padding = new Padding(2, 0, 0, 0), Margin = Padding.Empty
            };
            optRow1.Controls.Add(chkLight);
            optRow1.Controls.Add(chkLang);
            opts.Controls.Add(optRow2);
            opts.Controls.Add(optRow1);
            bar.Controls.Add(opts);
            chkLight.TabStop = false;
            chkLight.TabStop = false;
            chkLang.TabStop = false;
            chkGeo.TabStop = false;
            chkPayload.TabStop = false;
            chkNotify.TabStop = false;

            // Kompakte Box-Infos oben rechts
            Panel compact = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Card, Padding = new Padding(6, 6, 6, 2) };
            lblBoxCompact = new Label
            {
                Dock = DockStyle.Fill,
                Font = new Font("Segoe UI", 9),
                ForeColor = Theme.TextColor,
                TextAlign = ContentAlignment.TopRight,
                Text = "FB ...\nFRITZOS ..."
            };
            SetText(lblBoxCompact, "FB ...\nFRITZOS ...", "FB ...\nFRITZOS ...");
            compact.Controls.Add(lblBoxCompact);
            TableLayoutPanel topBar = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 2 };
            topBar.RowStyles.Add(new RowStyle(SizeType.Absolute, 72));
            topBar.RowStyles.Add(new RowStyle(SizeType.Absolute, 28));
            topBar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            topBar.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 200));
            topBar.Controls.Add(bar, 0, 0);
            topBar.Controls.Add(compact, 1, 0);
            statusLabel = new Label
            {
                Dock = DockStyle.Fill, AutoSize = false,
                ForeColor = Theme.Light ? Color.FromArgb(22, 56, 107) : Color.FromArgb(125, 211, 252),
                Font = new Font("Segoe UI", 10.5f, FontStyle.Bold),
                TextAlign = ContentAlignment.MiddleLeft, Margin = new Padding(4, 0, 0, 0)
            };
            statusTip = new ToolTip();
            statusTip.SetToolTip(statusLabel, "");
            topBar.Controls.Add(statusLabel, 0, 1);
            SetText(statusLabel, "Bereit", "Ready");
            root.Controls.Add(topBar, 0, 0);

            // KPIs
            FlowLayoutPanel kpis = new FlowLayoutPanel { Dock = DockStyle.Fill, WrapContents = false };
            kPkt = Kpi(kpis, "Pakete", "Packets");
            kBytes = Kpi(kpis, "Volumen", "Volume");
            kRate = Kpi(kpis, "Aktuell", "Current");
            kFlows = Kpi(kpis, "Verbindungen", "Connections");
            kHosts = Kpi(kpis, "Geräte (lokal)", "Devices (local)");
            kUp = Kpi(kpis, "↑ Upload", "↑ Upload");
            kDown = Kpi(kpis, "↓ Download", "↓ Download");
            root.Controls.Add(PanelBox(kpis), 0, 1);

            // Charts + Verbindungen
            TableLayoutPanel middle = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1 };
            middle.RowStyles.Add(new RowStyle(SizeType.Percent, 100));   // wichtig: sonst wird der Traffic-Chart auf ~50 px gequetscht
            middle.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 420));
            middle.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            timeChart = new TimeChart();
            protoChart = new ProtoChart();
            // Links: Traffic-Chart (feste Hoehe) + darunter die untere Box (Pro Geraet / Log / Probleme / Payload)
            TableLayoutPanel left = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 2, ColumnCount = 1, Margin = new Padding(0) };
            left.RowStyles.Add(new RowStyle(SizeType.Absolute, 112));
            left.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            left.Controls.Add(ChartBox("Traffic über Zeit", "Traffic over time", timeChart), 0, 0);
            middle.Controls.Add(left, 0, 0);
            dgFlows = MakeGrid("Von (Gerät)", "Nach", "Protokoll", "Pakete", "Volumen", "Zuletzt", "Land");
            string[] flowHeadsDe = { "Von (Gerät)", "Nach", "Protokoll", "Pakete", "Volumen", "Zuletzt", "Land" };
            string[] flowHeadsEn = { "From (device)", "To", "Protocol", "Packets", "Volume", "Last", "Country" };
            for (int i = 0; i < flowHeadsDe.Length; i++) SetHeader(dgFlows, i, flowHeadsDe[i], flowHeadsEn[i]);
            dgFlows.RowTemplate.Height = 24;   // kleinere Flaggen, kompaktere Zeilen
            dgFlows.ScrollBars = ScrollBars.None;   // eigener dunkler Scrollbalken
            flowBar = new DarkScrollBar { Dock = DockStyle.Right, Width = 10, BackColor = Theme.Card, ForeColor = Theme.TextColor, Visible = false };
            flowBar.ValueChanged += delegate
            {
                if (syncingScroll) return;
                syncingScroll = true;
                try { dgFlows.FirstDisplayedScrollingRowIndex = flowBar.Value; } catch { }
                syncingScroll = false;
            };
            dgFlows.MouseWheel += delegate(object sender, MouseEventArgs e) { WheelGrid(dgFlows, flowBar, e); };
            // Protokoll/Pakete/Volumen/Zuletzt/Land nur so breit wie nötig, Von/Nach bekommen den Rest
            int[] minW = { 0, 0, 85, 78, 88, 76, 76 };
            for (int i = 2; i < dgFlows.Columns.Count; i++)
            {
                dgFlows.Columns[i].AutoSizeMode = DataGridViewAutoSizeColumnMode.AllCells;
                dgFlows.Columns[i].MinimumWidth = minW[i];
            }
            for (int i = 0; i < dgFlows.Columns.Count; i++)
                dgFlows.Columns[i].SortMode = DataGridViewColumnSortMode.Programmatic;
            dgFlows.ColumnHeaderMouseClick += delegate(object sender, DataGridViewCellMouseEventArgs e)
            {
                if (e.ColumnIndex < 0) return;
                if (flowSortCol == e.ColumnIndex) flowSortAsc = !flowSortAsc;
                else { flowSortCol = e.ColumnIndex; flowSortAsc = true; }
                for (int i = 0; i < dgFlows.Columns.Count; i++)
                    dgFlows.Columns[i].HeaderCell.SortGlyphDirection = i == flowSortCol
                        ? (flowSortAsc ? SortOrder.Ascending : SortOrder.Descending) : SortOrder.None;
                UiTick(this, EventArgs.Empty);
            };
            dgFlows.CellClick += delegate(object sender, DataGridViewCellEventArgs e)
            {
                if (e.RowIndex < 0 || e.ColumnIndex != 0 || e.RowIndex >= dgFlows.Rows.Count) return;
                string cell = dgFlows.Rows[e.RowIndex].Cells[0].Value as string;
                string ip = ExtractIp(cell);
                if (ip == null) return;
                flowFilter = (flowFilter == ip) ? null : ip;
                UiTick(this, EventArgs.Empty);
            };
            dgFlows.CellDoubleClick += delegate(object sender, DataGridViewCellEventArgs e)
            {
                if (e.RowIndex < 0 || e.RowIndex >= dgFlows.Rows.Count) return;
                string ip = ExtractIp(dgFlows.Rows[e.RowIndex].Cells[0].Value as string);
                if (ip == null) return;
                flowFilter = ip;
                ShowProfile(ip);
                UiTick(this, EventArgs.Empty);
            };
            dgFlows.CellPainting += delegate(object sender, DataGridViewCellPaintingEventArgs e)
            {
                if (e.ColumnIndex != 6 || e.RowIndex < 0) return;
                string txt = e.Value as string;
                if (string.IsNullOrEmpty(txt)) return;
                Match mm = Regex.Match(txt, "([A-Za-z]{2})\\s*$");
                if (!mm.Success) return;
                string cc = mm.Groups[1].Value.ToUpperInvariant();
                e.PaintBackground(e.ClipBounds, (e.State & DataGridViewElementStates.Selected) != DataGridViewElementStates.None);
                Bitmap fl = Flags.Get(cc);
                if (fl != null)
                    e.Graphics.DrawImage(fl, e.CellBounds.X + 4, e.CellBounds.Y + (e.CellBounds.Height - fl.Height) / 2);
                using (SolidBrush tb = new SolidBrush(e.CellStyle.ForeColor))
                using (StringFormat sf = new StringFormat { LineAlignment = StringAlignment.Center })
                    e.Graphics.DrawString(cc, e.CellStyle.Font, tb, e.CellBounds.X + 43, e.CellBounds.Y + e.CellBounds.Height / 2f, sf);
                e.Handled = true;
            };
            btnClearFilter = new Button { FlatStyle = FlatStyle.Flat, Height = 24, Width = 92, BackColor = Theme.Btn, ForeColor = Theme.TextColor, Margin = new Padding(6, 1, 2, 1), TextAlign = ContentAlignment.MiddleLeft, Padding = new Padding(8, 0, 2, 0) };
            SetText(btnClearFilter, "Filter: alle", "Filter: all");
            btnClearFilter.Click += delegate { flowFilter = null; UiTick(this, EventArgs.Empty); };
            ToolTip filterTip = new ToolTip();
            SetTip(filterTip, btnClearFilter, "Klick auf ein Gerät (in dieser Tabelle oder unten bei 'Pro Gerät') filtert die Verbindungen. Klick auf dasselbe Gerät hebt den Filter auf.",
                                              "Click a device (here or in 'Per device' below) to filter connections. Click it again to clear the filter.");
            FlowLayoutPanel tools = new FlowLayoutPanel
            {
                Dock = DockStyle.Top, Height = 30, WrapContents = false, BackColor = Theme.Card,
                Padding = new Padding(2, 3, 2, 2), Margin = Padding.Empty
            };
            Panel flowPanel = new Panel { Dock = DockStyle.Fill, Margin = new Padding(0) };
            flowPanel.Controls.Add(dgFlows);
            Button btnExport = new Button { FlatStyle = FlatStyle.Flat, Height = 24, Width = 100, BackColor = Theme.Btn, ForeColor = Theme.TextColor, Margin = new Padding(6, 1, 2, 1) };
            SetText(btnExport, "HTML-Export", "HTML export");
            SetTip(filterTip, btnExport, "Verbindungen und Verteilung als HTML-Datei im Rechner-Ordner speichern.",
                                          "Save connections and distribution as an HTML file in the computer folder.");
            btnExport.Click += delegate { ExportHtml(); };
            Label searchLabel = new Label { Text = Lang.T("Suche:", "Search:"), Width = 52, Height = 23,
                ForeColor = Theme.Muted, Font = new Font("Segoe UI", 9), TextAlign = ContentAlignment.MiddleLeft,
                Margin = new Padding(2, 3, 2, 1) };
            SetText(searchLabel, "Suche:", "Search:");
            TextBox txtSearch = new TextBox { Width = 260, BackColor = Theme.Input, ForeColor = Theme.TextColor,
                Font = new Font("Segoe UI", 9), BorderStyle = BorderStyle.FixedSingle, Margin = new Padding(2, 1, 2, 1) };
            txtSearch.TextChanged += delegate
            {
                flowSearch = txtSearch.Text.Trim();
                searchTimer.Stop();
                searchTimer.Start();   // Suche erst nach kurzer Pause anwenden - Tippen bleibt flüssig
            };
            txtSearch.KeyDown += delegate(object sender, KeyEventArgs ke)
            {
                if (ke.KeyCode != Keys.Escape) return;
                ke.SuppressKeyPress = true;
                txtSearch.Clear();
                searchTimer.Stop();
                searchTimer.Start();
            };
            SetTip(filterTip, txtSearch, "Name, Domain, IP oder Protokoll - alle Verbindungen durchsuchen. Esc löscht die Eingabe.",
                                         "Name, domain, IP or protocol - search all connections. Esc clears the input.");
            tools.Controls.Add(searchLabel);
            tools.Controls.Add(txtSearch);
            tools.Controls.Add(btnExport);
            tools.Controls.Add(btnClearFilter);
            // Filter-Button zieht sich bis zum rechten Rand auf; Suchbox bleibt fest auf 260 px
            // (440 = feste Breiten 52+260+100 plus alle horizontalen Ränder/Paddings)
            tools.Resize += delegate { btnClearFilter.Width = Math.Max(92, tools.ClientSize.Width - 440); };
            flowPanel.Controls.Add(tools);
            flowPanel.Controls.Add(flowBar);
            // Rechts unter den Verbindungen: Protokoll-Balken, Verteilung und die genutzten DNS-Server
            dnsLabel = new Label
            {
                Dock = DockStyle.Fill, ForeColor = Theme.Muted, TextAlign = ContentAlignment.MiddleLeft,
                Font = new Font("Segoe UI", 8.5f), BackColor = Theme.Card, Tag = "muted", Padding = new Padding(12, 0, 0, 0)
            };
            SetText(dnsLabel, "DNS-Server im Einsatz: –", "DNS servers in use: –");
            TableLayoutPanel right = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 4, ColumnCount = 1, Margin = new Padding(0) };
            right.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            right.RowStyles.Add(new RowStyle(SizeType.Absolute, 54));
            right.RowStyles.Add(new RowStyle(SizeType.Absolute, 44));
            right.RowStyles.Add(new RowStyle(SizeType.Absolute, 22));
            right.Controls.Add(flowPanel, 0, 0);
            right.Controls.Add(ChartBox("Protokolle", "Protocols", protoChart), 0, 1);
            right.Controls.Add(BuildProtoStats(), 0, 2);
            right.Controls.Add(dnsLabel, 0, 3);
            middle.Controls.Add(right, 1, 0);
            root.Controls.Add(middle, 0, 2);

            // Unten: Pro Geraet + Log
            TabControl tabs = new TabControl { Dock = DockStyle.Fill };
            mainTabs = tabs;
            // Tabs selbst zeichnen - Windows sonst mit Systemfarben (hell) trotz dunklem Design
            tabs.DrawMode = TabDrawMode.OwnerDrawFixed;
            tabs.SizeMode = TabSizeMode.Fixed;
            tabs.Padding = new Point(10, 5);
            tabs.ItemSize = new Size(150, 24);
            tabs.DrawItem += delegate(object sender, DrawItemEventArgs e)
            {
                Rectangle r = tabs.GetTabRect(e.Index);
                bool sel = e.Index == tabs.SelectedIndex;
                using (SolidBrush b = new SolidBrush(sel ? Theme.Card : Theme.Bg))
                    e.Graphics.FillRectangle(b, r);
                if (e.Index >= 0 && e.Index < tabs.TabPages.Count)
                {
                    using (Font sf = new Font(tabs.Font, sel ? FontStyle.Bold : FontStyle.Regular))
                        TextRenderer.DrawText(e.Graphics, tabs.TabPages[e.Index].Text, sf, r,
                            sel ? Theme.TextColor : Theme.Muted,
                            TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
                    if (sel) using (SolidBrush ab = new SolidBrush(Theme.SelBg))
                        e.Graphics.FillRectangle(ab, r.Left + 6, r.Bottom - 3, Math.Max(1, r.Width - 12), 2);
                }
            };
            dgDevs = MakeGrid("Gerät", "Hersteller", "System", "Pakete");   // System ausgeblendet (im Profil sichtbar)
            SetHeader(dgDevs, 0, "Gerät", "Device");
            SetHeader(dgDevs, 1, "Hersteller", "Vendor");
            SetHeader(dgDevs, 2, "System", "System");
            SetHeader(dgDevs, 3, "Pakete", "Packets");
            dgDevs.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
            dgDevs.MultiSelect = false;
            dgDevs.Font = new Font("Segoe UI", 10);
            dgDevs.Columns[0].AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill;
            dgDevs.Columns[0].FillWeight = 100;
            dgDevs.Columns[1].AutoSizeMode = DataGridViewAutoSizeColumnMode.AllCells;
            dgDevs.Columns[2].Visible = false;
            dgDevs.Columns[3].AutoSizeMode = DataGridViewAutoSizeColumnMode.AllCells;
            for (int i = 0; i < dgDevs.Columns.Count; i++)
                dgDevs.Columns[i].SortMode = DataGridViewColumnSortMode.Programmatic;
            dgDevs.ColumnHeaderMouseClick += delegate(object sender, DataGridViewCellMouseEventArgs e)
            {
                if (e.ColumnIndex < 0) return;
                if (devSortCol == e.ColumnIndex) devSortAsc = !devSortAsc;
                else { devSortCol = e.ColumnIndex; devSortAsc = true; }
                for (int i = 0; i < dgDevs.Columns.Count; i++)
                    dgDevs.Columns[i].HeaderCell.SortGlyphDirection = i == devSortCol
                        ? (devSortAsc ? SortOrder.Ascending : SortOrder.Descending) : SortOrder.None;
                UiTick(this, EventArgs.Empty);
            };
            dgDevs.CellClick += delegate(object sender, DataGridViewCellEventArgs e)
            {
                if (e.RowIndex < 0 || e.RowIndex >= dgDevs.Rows.Count) return;
                string cell = dgDevs.Rows[e.RowIndex].Cells[0].Value as string;
                string ip = ExtractIp(cell);
                if (ip == null) return;
                flowFilter = (flowFilter == ip) ? null : ip;
                UiTick(this, EventArgs.Empty);
            };
            dgDevs.CellDoubleClick += delegate(object sender, DataGridViewCellEventArgs e)
            {
                if (e.RowIndex < 0 || e.RowIndex >= dgDevs.Rows.Count) return;
                string ip = ExtractIp(dgDevs.Rows[e.RowIndex].Cells[0].Value as string);
                if (ip != null) ShowProfile(ip);
            };
            SetTip(filterTip, dgDevs, "Klick filtert die Verbindungen, Doppelklick öffnet das Geräteprofil. System-Hinweise entstehen passiv aus DHCP, mDNS und TTL.",
                                      "Click filters connections, double-click opens the device profile. System hints come passively from DHCP, mDNS and TTL.");
            TabPage tpDev = new TabPage("Pro Gerät") { BackColor = Theme.Card, ForeColor = Theme.TextColor };
            SetText(tpDev, "Pro Gerät", "Per device");
            SetTip(filterTip, tpDev, "Pro Gerät — wohin verbindet es sich", "Per device — where does it connect");
            dgDevs.ScrollBars = ScrollBars.None;
            devBar = new DarkScrollBar { Dock = DockStyle.Right, Width = 10, BackColor = Theme.Card, ForeColor = Theme.TextColor, Visible = false };
            devBar.ValueChanged += delegate
            {
                if (syncingScroll) return;
                syncingScroll = true;
                try { dgDevs.FirstDisplayedScrollingRowIndex = devBar.Value; } catch { }
                syncingScroll = false;
            };
            dgDevs.MouseWheel += delegate(object sender, MouseEventArgs e) { WheelGrid(dgDevs, devBar, e); };
            Panel devWrap = new Panel { Dock = DockStyle.Fill };
            devWrap.Controls.Add(dgDevs);
            devWrap.Controls.Add(devBar);
            tpDev.Controls.Add(devWrap);
            txtLog = new TextBox { Multiline = true, ReadOnly = true, Dock = DockStyle.Fill, ScrollBars = ScrollBars.Vertical, BackColor = Theme.Input, ForeColor = Theme.Muted, Font = new Font("Consolas", 9) };
            TabPage tpLog = new TabPage("Log") { BackColor = Theme.Card, ForeColor = Theme.TextColor };
            logTab = tpLog;
            SetText(tpLog, "Log", "Log");
            tpLog.Controls.Add(txtLog);
            tabs.TabPages.Add(tpDev);
            tabs.TabPages.Add(tpLog);

            Panel tpIssues = new Panel { BackColor = Theme.Card, ForeColor = Theme.TextColor };
            issuesTab = tpIssues;
            SetText(tpIssues, "Probleme", "Issues");
            dgIssues = MakeGrid("Zeit", "Art", "Meldung");
            SetHeader(dgIssues, 0, "Zeit", "Time");
            SetHeader(dgIssues, 1, "Art", "Type");
            SetHeader(dgIssues, 2, "Meldung", "Message");
            dgIssues.Font = new Font("Segoe UI", 10);
            dgIssues.Columns[0].FillWeight = 35;
            dgIssues.Columns[1].FillWeight = 35;
            dgIssues.Columns[2].FillWeight = 180;
            issueDetail = new TextBox
            {
                Multiline = true, ReadOnly = true, Dock = DockStyle.Bottom, Height = 280,
                BackColor = Theme.Input, ForeColor = Theme.TextColor,
                Font = new Font("Consolas", 9), ScrollBars = ScrollBars.Both, WordWrap = false
            };
            SetText(issueDetail, "Zeile auswählen, dann Rechtsklick für Details und Aktionen.", "Select a row, right-click for details and actions.");
            dgIssues.SelectionChanged += delegate { ShowIssueDetails(); };
            ContextMenuStrip issueMenu = new ContextMenuStrip();
            ToolStripMenuItem miIssueDetails = new ToolStripMenuItem(Lang.T("Details anzeigen", "Show details"));
            ToolStripMenuItem miIssueDevice = new ToolStripMenuItem(Lang.T("Gerät filtern", "Filter device"));
            ToolStripMenuItem miIssueProfile = new ToolStripMenuItem(Lang.T("Geräteprofil öffnen", "Open device profile"));
            ToolStripMenuItem miIssueLog = new ToolStripMenuItem(Lang.T("Im Log anzeigen", "Show in log"));
            ToolStripMenuItem miIssueCopy = new ToolStripMenuItem(Lang.T("Meldung kopieren", "Copy message"));
            ToolStripMenuItem miIssueFile = new ToolStripMenuItem(Lang.T("Logdatei öffnen", "Open log file"));
            miIssueDetails.Click += delegate { ShowIssueDetails(); };
            miIssueDevice.Click += delegate { IssueAction(1); };
            miIssueProfile.Click += delegate { IssueAction(2); };
            miIssueLog.Click += delegate { IssueAction(3); };
            miIssueCopy.Click += delegate { IssueAction(4); };
            miIssueFile.Click += delegate { IssueAction(5); };
            issueMenu.Items.Add(miIssueDetails);
            issueMenu.Items.Add(new ToolStripSeparator());
            issueMenu.Items.Add(miIssueDevice);
            issueMenu.Items.Add(miIssueProfile);
            issueMenu.Items.Add(new ToolStripSeparator());
            issueMenu.Items.Add(miIssueLog);
            issueMenu.Items.Add(miIssueFile);
            issueMenu.Items.Add(new ToolStripSeparator());
            issueMenu.Items.Add(miIssueCopy);
            issueMenu.Opening += delegate
            {
                string ip = CurrentIssueIp();
                miIssueDevice.Enabled = ip != null;
                miIssueProfile.Enabled = ip != null;
            };
            dgIssues.ContextMenuStrip = issueMenu;
            langActions.Add(delegate
            {
                miIssueDetails.Text = Lang.T("Details anzeigen", "Show details");
                miIssueDevice.Text = Lang.T("Gerät filtern", "Filter device");
                miIssueProfile.Text = Lang.T("Geräteprofil öffnen", "Open device profile");
                miIssueLog.Text = Lang.T("Im Log anzeigen", "Show in log");
                miIssueCopy.Text = Lang.T("Meldung kopieren", "Copy message");
                miIssueFile.Text = Lang.T("Logdatei öffnen", "Open log file");
            });
            Panel issuePanel = new Panel { Dock = DockStyle.Fill };
            issuePanel.Controls.Add(dgIssues);
            issuePanel.Controls.Add(issueDetail);
            // Suche + Export in einer Zeile ueber der Tabelle
            FlowLayoutPanel itools = new FlowLayoutPanel
            {
                Dock = DockStyle.Top, Height = 30, WrapContents = false, BackColor = Theme.Card,
                Padding = new Padding(2, 3, 2, 2), Margin = Padding.Empty
            };
            Label ilabel = new Label { Text = Lang.T("Suche:", "Search:"), Width = 52, Height = 23,
                ForeColor = Theme.Muted, Font = new Font("Segoe UI", 9), TextAlign = ContentAlignment.MiddleLeft,
                Margin = new Padding(2, 3, 2, 1) };
            SetText(ilabel, "Suche:", "Search:");
            issueSearch = new TextBox { Width = 160, BackColor = Theme.Input, ForeColor = Theme.TextColor,
                Font = new Font("Segoe UI", 9), BorderStyle = BorderStyle.FixedSingle, Margin = new Padding(2, 1, 2, 1) };
            issueSearch.TextChanged += delegate { FillIssuesGrid(); };
            SetTip(filterTip, issueSearch, "Meldungen, Art oder Uhrzeit suchen", "Search messages, type or time");
            itools.Controls.Add(ilabel);
            itools.Controls.Add(issueSearch);
            Button ibtnExport = new Button
            {
                FlatStyle = FlatStyle.Flat, Height = 24, Width = 150,
                BackColor = Theme.Btn, ForeColor = Theme.TextColor, Margin = new Padding(6, 1, 2, 1)
            };
            SetText(ibtnExport, "Probleme-Export", "Issues export");
            SetTip(filterTip, ibtnExport, "Alle erkannten Probleme als HTML-Datei im Rechner-Ordner speichern.",
                                          "Save all detected issues as an HTML file in the computer folder.");
            ibtnExport.Click += delegate { ExportProblemeHtml(); };
            itools.Controls.Add(ibtnExport);
            issuePanel.Controls.Add(itools);
            issuePanel.Controls.SetChildIndex(itools, 1);
            issuesExportPath = new Label { Text = "", Dock = DockStyle.Top, Height = 20, ForeColor = Theme.Muted,
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold), TextAlign = ContentAlignment.MiddleLeft,
                Padding = new Padding(6, 0, 0, 0), Tag = "muted" };
            issuePanel.Controls.Add(issuesExportPath);
            issuePanel.Controls.SetChildIndex(issuesExportPath, 1);
            tpIssues.Controls.Add(issuePanel);
            SetTip(filterTip, tpIssues, "Erkannte Fehler und Warnungen - neueste zuerst. Rechtsklick: Details, Gerät filtern, Profil, Log, Kopieren.", "Detected errors and warnings - newest first. Right-click: details, device filter, profile, log, copy.");
            // FB-Ereignisse: eigene Seite im Analysen-Fenster
            boxEventsTab = new Panel { BackColor = Theme.Card, ForeColor = Theme.TextColor };
            dgBoxEvents = MakeGrid("Zeit", "Art", "Ereignis");
            SetHeader(dgBoxEvents, 0, "Zeit", "Time");
            SetHeader(dgBoxEvents, 1, "Art", "Type");
            SetHeader(dgBoxEvents, 2, "Ereignis", "Event");
            dgBoxEvents.Columns[0].FillWeight = 35;
            dgBoxEvents.Columns[1].FillWeight = 35;
            dgBoxEvents.Columns[2].FillWeight = 180;
            dgBoxEvents.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
            dgBoxEvents.MultiSelect = false;
            dgBoxEvents.Font = new Font("Segoe UI", 10);
            boxEventDetail = new TextBox
            {
                Multiline = true, ReadOnly = true, Dock = DockStyle.Bottom, Height = 180,
                BackColor = Theme.Input, ForeColor = Theme.TextColor,
                Font = new Font("Consolas", 9), ScrollBars = ScrollBars.Both, WordWrap = false
            };
            SetText(boxEventDetail, "Zeile auswählen, um das Ereignis zu sehen.", "Select a row to see the event.");
            dgBoxEvents.SelectionChanged += delegate
            {
                if (dgBoxEvents.CurrentRow == null || !(dgBoxEvents.CurrentRow.Tag is string[])) return;
                string[] ev = (string[])dgBoxEvents.CurrentRow.Tag;
                boxEventDetail.Text = Lang.T("Zeit", "Time") + ": " + ev[0] + Environment.NewLine +
                                      Lang.T("Art", "Type") + ": " + ev[1] + Environment.NewLine + Environment.NewLine + ev[2];
            };
            Panel boxPanel = new Panel { Dock = DockStyle.Fill };
            boxPanel.Controls.Add(dgBoxEvents);
            boxPanel.Controls.Add(boxEventDetail);
            FlowLayoutPanel btools = new FlowLayoutPanel
            {
                Dock = DockStyle.Top, Height = 30, WrapContents = false, BackColor = Theme.Card,
                Padding = new Padding(2, 3, 2, 2), Margin = Padding.Empty
            };
            Label blabel = new Label { Text = Lang.T("Suche:", "Search:"), Width = 52, Height = 23,
                ForeColor = Theme.Muted, Font = new Font("Segoe UI", 9), TextAlign = ContentAlignment.MiddleLeft,
                Margin = new Padding(2, 3, 2, 1) };
            SetText(blabel, "Suche:", "Search:");
            boxEventSearch = new TextBox { Width = 160, BackColor = Theme.Input, ForeColor = Theme.TextColor,
                Font = new Font("Segoe UI", 9), BorderStyle = BorderStyle.FixedSingle, Margin = new Padding(2, 1, 2, 1) };
            boxEventSearch.TextChanged += delegate { FillBoxEventsGrid(); };
            SetTip(filterTip, boxEventSearch, "FB-Ereignisse durchsuchen", "Search box events");
            Button bexport = new Button { FlatStyle = FlatStyle.Flat, Height = 24, Width = 150,
                BackColor = Theme.Btn, ForeColor = Theme.TextColor, Margin = new Padding(6, 1, 2, 1) };
            SetText(bexport, "Ereignis-Export", "Events export");
            bexport.Click += delegate { ExportBoxEventsHtml(); };
            btools.Controls.Add(blabel);
            btools.Controls.Add(boxEventSearch);
            btools.Controls.Add(bexport);
            boxPanel.Controls.Add(btools);
            boxPanel.Controls.SetChildIndex(btools, 1);
            eventsExportPath = new Label { Text = "", Dock = DockStyle.Top, Height = 20, ForeColor = Theme.Muted,
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold), TextAlign = ContentAlignment.MiddleLeft,
                Padding = new Padding(6, 0, 0, 0), Tag = "muted" };
            boxPanel.Controls.Add(eventsExportPath);
            boxPanel.Controls.SetChildIndex(eventsExportPath, 1);
            boxEventsTab.Controls.Add(boxPanel);
            SetTip(filterTip, boxEventsTab, "Ereignisse der FRITZBox (aus dem Box-Log) - mit Suche und HTML-Export.",
                                          "FRITZBox events (from the box log) - with search and HTML export.");
            // TR-064: alle auslesbaren Box-Informationen gesammelt
            tr064Tab = new Panel { BackColor = Theme.Card, ForeColor = Theme.TextColor };
            tr064View = new TextBox
            {
                Multiline = true, ReadOnly = true, Dock = DockStyle.Fill,
                BackColor = Theme.Input, ForeColor = Theme.TextColor,
                Font = new Font("Consolas", 9.5f), ScrollBars = ScrollBars.Both, WordWrap = false
            };
            SetText(tr064View, "Keine TR-064-Werte gelesen - nach dem Verbinden verfügbar.",
                               "No TR-064 values read - available after connecting.");
            // Echte Geraetetabelle: Spalten nebeneinander, Breiten ziehbar, Hoehe verschiebbar
            dgTr064Devices = MakeGrid("", "", "", "", "", "", "", "", "");
            string[] devHeadsDe = { "Name", "IP", "MAC", "Profil", "WAN", "Anbindung", "Band", "Tempo", "WLAN-Details" };
            string[] devHeadsEn = { "Name", "IP", "MAC", "Profile", "WAN", "Connection", "Band", "Speed", "Wi-Fi details" };
            for (int i = 0; i < devHeadsDe.Length; i++) SetHeader(dgTr064Devices, i, devHeadsDe[i], devHeadsEn[i]);
            dgTr064Devices.Dock = DockStyle.Fill;
            dgTr064Devices.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None;
            dgTr064Devices.AllowUserToResizeColumns = true;
            dgTr064Devices.AllowUserToResizeRows = false;
            dgTr064Devices.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing;
            dgTr064Devices.RowTemplate.Height = 22;
            dgTr064Devices.ScrollBars = ScrollBars.Both;
            int[] defWidths = { 200, 125, 155, 110, 105, 95, 80, 100, 210 };
            for (int i = 0; i < dgTr064Devices.Columns.Count; i++)
            {
                dgTr064Devices.Columns[i].Width = i < savedTr064Widths.Length && savedTr064Widths[i] >= 30
                    ? savedTr064Widths[i] : defWidths[i];
                dgTr064Devices.Columns[i].SortMode = DataGridViewColumnSortMode.Programmatic;
            }
            dgTr064Devices.ColumnWidthChanged += delegate { QueueLayoutSave(); };
            dgTr064Devices.ColumnHeaderMouseClick += delegate(object s, DataGridViewCellMouseEventArgs e)
            {
                if (e.Button != MouseButtons.Left || e.ColumnIndex < 0) return;
                if (tr064SortCol == e.ColumnIndex)
                    tr064SortDir = tr064SortDir == SortOrder.Ascending ? SortOrder.Descending : SortOrder.Ascending;
                else
                {
                    tr064SortCol = e.ColumnIndex;
                    tr064SortDir = SortOrder.Ascending;
                }
                FillTr064View();
                QueueLayoutSave();
            };

            SplitContainer split = new SplitContainer
            {
                Dock = DockStyle.Fill,
                BackColor = Theme.Card,
                Orientation = Orientation.Horizontal,
                SplitterDistance = Math.Max(60, Math.Min(savedTr064Height, 600)),
                Panel1MinSize = 60,
                Panel2MinSize = 60
            };
            tr064Split = split;
            split.Panel1.BackColor = Theme.Card;
            split.Panel2.BackColor = Theme.Card;
            split.Panel1.Controls.Add(dgTr064Devices);
            split.Panel2.Controls.Add(tr064View);
            split.SplitterMoved += delegate { QueueLayoutSave(); };

            Panel tpanel = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Card };
            tpanel.Controls.Add(split);
            FlowLayoutPanel ttools = new FlowLayoutPanel
            {
                Dock = DockStyle.Top, Height = 30, WrapContents = false, BackColor = Theme.Card,
                Padding = new Padding(2, 3, 2, 2), Margin = Padding.Empty
            };
            Label tlabel = new Label { Text = Lang.T("Suche:", "Search:"), Width = 52, Height = 23,
                ForeColor = Theme.Muted, Font = new Font("Segoe UI", 9), TextAlign = ContentAlignment.MiddleLeft,
                Margin = new Padding(2, 3, 2, 1) };
            SetText(tlabel, "Suche:", "Search:");
            tr064Search = new TextBox { Width = 160, BackColor = Theme.Input, ForeColor = Theme.TextColor,
                Font = new Font("Segoe UI", 9), BorderStyle = BorderStyle.FixedSingle, Margin = new Padding(2, 1, 2, 1) };
            tr064Search.TextChanged += delegate { FillTr064View(); };
            SetTip(filterTip, tr064Search, "TR-064-Werte durchsuchen", "Search TR-064 values");
            Button texport = new Button { FlatStyle = FlatStyle.Flat, Height = 24, Width = 130,
                BackColor = Theme.Btn, ForeColor = Theme.TextColor, Margin = new Padding(6, 1, 2, 1) };
            SetText(texport, "TR-064-Export", "TR-064 export");
            texport.Click += delegate { ExportTr064Html(); };
            ttools.Controls.Add(tlabel);
            ttools.Controls.Add(tr064Search);
            ttools.Controls.Add(texport);
            tpanel.Controls.Add(ttools);
            tpanel.Controls.SetChildIndex(ttools, 1);
            tr064ExportPath = new Label { Text = "", Dock = DockStyle.Top, Height = 20, ForeColor = Theme.Muted,
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold), TextAlign = ContentAlignment.MiddleLeft,
                Padding = new Padding(6, 0, 0, 0), Tag = "muted" };
            tpanel.Controls.Add(tr064ExportPath);
            tpanel.Controls.SetChildIndex(tr064ExportPath, 1);
            tr064Tab.Controls.Add(tpanel);
            SetTip(filterTip, tr064Tab, "Alle auslesbaren TR-064-Werte der FRITZBox - mit Suche und HTML-Export.",
                                       "All readable TR-064 values of the FRITZBox - with search and HTML export.");
            // Probleme und Payload leben jetzt im Analysen-Fenster (schmaler Button unten rechts in der Kopfzeile)
            Panel tpPayload = new Panel { BackColor = Theme.Card, ForeColor = Theme.TextColor };
            SetText(tpPayload, "Payload", "Payload");
            dgPayload = MakeGrid("Zeit", "Von (Gerät)", "Nach", "Art", "Details", "Warnung", "Redakt.", "Inhalt");
            SetHeader(dgPayload, 0, "Zeit", "Time");
            SetHeader(dgPayload, 1, "Von (Gerät)", "From (device)");
            SetHeader(dgPayload, 2, "Nach", "To");
            SetHeader(dgPayload, 3, "Art", "Type");
            SetHeader(dgPayload, 4, "Details", "Details");
            SetHeader(dgPayload, 5, "Warnung", "Warning");
            SetHeader(dgPayload, 6, "Redakt.", "Redact.");
            SetHeader(dgPayload, 7, "Inhalt", "Content");
            dgPayload.Columns[0].FillWeight = 35;
            dgPayload.Columns[1].FillWeight = 60;
            dgPayload.Columns[2].FillWeight = 60;
            dgPayload.Columns[3].FillWeight = 40;
            dgPayload.Columns[4].FillWeight = 120;
            dgPayload.Columns[5].FillWeight = 70;
            dgPayload.Columns[6].FillWeight = 35;
            dgPayload.Columns[7].FillWeight = 120;
            dgPayload.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
            dgPayload.MultiSelect = false;
            dgPayload.DefaultCellStyle.WrapMode = DataGridViewTriState.False;
            dgPayload.AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.None;
            dgPayload.RowTemplate.Height = 22;
            dgPayload.Font = new Font("Segoe UI", 10);
            payloadDetail = new TextBox
            {
                Multiline = true, ReadOnly = true, Dock = DockStyle.Bottom, Height = 320,
                ScrollBars = ScrollBars.Both, WordWrap = false, BackColor = Theme.Input, ForeColor = Theme.TextColor,
                Font = new Font("Consolas", 9)
            };
            SetText(payloadDetail, "Zeile auswählen, um den vollständigen Inhalt zu sehen.", "Select a row to see the full content.");
            dgPayload.SelectionChanged += delegate
            {
                if (payloadSyncing) return;
                if (dgPayload.CurrentRow == null || !(dgPayload.CurrentRow.Tag is string[])) return;
                string[] tag = (string[])dgPayload.CurrentRow.Tag;
                selectedPayloadKey = tag[0];
                StringBuilder d = new StringBuilder();
                d.Append(CellText(dgPayload.CurrentRow, 0)).Append("  ")
                 .Append(CellText(dgPayload.CurrentRow, 1)).Append(" → ")
                 .Append(CellText(dgPayload.CurrentRow, 2)).AppendLine();
                if (tag.Length > 2 && tag[2].Length > 0) d.Append(Lang.T("Art", "Type")).Append(": ").AppendLine(tag[2]);
                if (tag.Length > 3 && tag[3].Length > 0) d.Append(Lang.T("Details", "Details")).Append(": ").AppendLine(tag[3]);
                if (tag.Length > 4 && tag[4].Length > 0) d.Append(Lang.T("Warnung", "Warning")).Append(": ").AppendLine(tag[4]);
                if (tag.Length > 5 && tag[5] != "0") d.Append(Lang.T("Redaktionen", "Redactions")).Append(": ").AppendLine(tag[5]);
                if (tag.Length > 6 && tag[6].Length > 0) d.AppendLine(tag[6]);
                if (d.Length > 0) d.AppendLine();
                payloadDetail.Text = d.ToString() + tag[1];
            };
            Panel payloadPanel = new Panel { Dock = DockStyle.Fill };
            payloadPanel.Controls.Add(dgPayload);
            payloadPanel.Controls.Add(payloadDetail);
            // Suche + Export in einer Zeile über der Payload-Tabelle
            FlowLayoutPanel ptools = new FlowLayoutPanel
            {
                Dock = DockStyle.Top, Height = 30, WrapContents = false, BackColor = Theme.Card,
                Padding = new Padding(2, 3, 2, 2), Margin = Padding.Empty
            };
            Label psearchLabel = new Label { Text = Lang.T("Suche:", "Search:"), Width = 52, Height = 23,
                ForeColor = Theme.Muted, Font = new Font("Segoe UI", 9), TextAlign = ContentAlignment.MiddleLeft,
                Margin = new Padding(2, 3, 2, 1) };
            SetText(psearchLabel, "Suche:", "Search:");
            payloadSearch = new TextBox { Width = 150, BackColor = Theme.Input, ForeColor = Theme.TextColor,
                Font = new Font("Segoe UI", 9), BorderStyle = BorderStyle.FixedSingle, Margin = new Padding(2, 1, 2, 1) };
            payloadSearch.TextChanged += delegate { UiTick(this, EventArgs.Empty); };
            SetTip(filterTip, payloadSearch, "Gerät, Ziel, Art, Details oder Stichwort im Payload suchen",
                                          "Search device, target, type, details or keyword in payload");
            Button pbtnExport = new Button { FlatStyle = FlatStyle.Flat, Height = 24, Width = 140,
                BackColor = Theme.Btn, ForeColor = Theme.TextColor, Margin = new Padding(6, 1, 2, 1) };
            SetText(pbtnExport, "Payload-Export", "Payload export");
            SetTip(filterTip, pbtnExport, "Redigierte Payload-Einträge als HTML-Datei im Rechner-Ordner speichern.",
                                          "Save redacted payload entries as an HTML file in the computer folder.");
            pbtnExport.Click += delegate { ExportPayloadHtml(); };
            ptools.Controls.Add(psearchLabel);
            ptools.Controls.Add(payloadSearch);
            ptools.Controls.Add(pbtnExport);
            payloadPanel.Controls.Add(ptools);
            payloadPanel.Controls.SetChildIndex(ptools, 1);
            payloadExportPath = new Label { Text = "", Dock = DockStyle.Top, Height = 20, ForeColor = Theme.Muted,
                Font = new Font("Segoe UI", 8.5f, FontStyle.Bold), TextAlign = ContentAlignment.MiddleLeft,
                Padding = new Padding(6, 0, 0, 0), Tag = "muted" };
            payloadPanel.Controls.Add(payloadExportPath);
            payloadPanel.Controls.SetChildIndex(payloadExportPath, 1);
            tpPayload.Controls.Add(payloadPanel);
            SetTip(filterTip, tpPayload, "Klartext-Inhalte erscheinen nur, wenn oben 'Payload' aktiviert ist. Sensible Felder werden entfernt.",
                                         "Plain-text content only appears when 'Payload' is enabled above. Sensitive fields are removed.");
            analysePayloadTab = tpPayload;
            left.Controls.Add(tabs, 0, 1);
        }

        private static Color PanelColor() { return Theme.Card; }

        private void FitTabs()
        {
            try
            {
                if (mainTabs == null || mainTabs.TabPages.Count == 0) return;
                int w = Math.Max(70, (mainTabs.Width - 8) / mainTabs.TabPages.Count);
                if (mainTabs.ItemSize.Width != w)
                    mainTabs.ItemSize = new Size(w, 24);
            }
            catch { }
        }

        // Analysen-Fenster: Probleme und Payload ausfuehrlich in einem eigenen Fenster
        private void EnsureAnalyseForm()
        {
            if (analyseForm != null && !analyseForm.IsDisposed) return;
            Form f = new Form();
            analyseForm = f;
            f.Text = Lang.T("Analysen - Probleme und Payload", "Analysis - issues and payload");
            f.Icon = Icon;
            f.BackColor = Theme.Bg;
            f.ForeColor = Theme.TextColor;
            f.Font = new Font("Segoe UI", 9);
            f.MinimumSize = new Size(600, 400);
            Rectangle b = savedAnalyseBounds;
            if (b.Width > 300 && b.Height > 200 && Screen.AllScreens.Any(sc => sc.Bounds.IntersectsWith(b)))
            {
                f.StartPosition = FormStartPosition.Manual;
                f.Bounds = new Rectangle(b.X, b.Y, Math.Max(b.Width, 600), Math.Max(b.Height, 400));
            }
            else
            {
                f.StartPosition = FormStartPosition.CenterParent;
                f.Size = new Size(1080, 660);
            }
            f.WindowState = FormWindowState.Maximized;   // Standard: maximiert
            // Zwei Panels - kein TabControl, daher keine hellen System-Kanten
            Panel pages = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Bg };
            analysePages = pages;
            if (issuesTab != null) { issuesTab.Dock = DockStyle.Fill; pages.Controls.Add(issuesTab); }
            if (analysePayloadTab != null) { analysePayloadTab.Dock = DockStyle.Fill; pages.Controls.Add(analysePayloadTab); }
            Panel nav = new Panel { Dock = DockStyle.Top, Height = 36, BackColor = Theme.Bg };
            analyseNav = new Button[2];
            string[] navDe = { "Probleme", "Payload" }, navEn = { "Issues", "Payload" };
            for (int i = 0; i < analyseNav.Length; i++)
            {
                Button nb = new Button
                {
                    Text = Lang.T(navDe[i], navEn[i]), FlatStyle = FlatStyle.Flat,
                    Width = 150, Height = 30, Location = new Point(6 + i * 156, 2),
                    BackColor = Theme.Btn, ForeColor = Theme.TextColor,
                    Font = new Font("Segoe UI", 9, FontStyle.Bold)
                };
                int idx = i;
                SetText(nb, navDe[i], navEn[i]);
                nb.Click += delegate { ShowAnalysePage(idx); };
                analyseNav[i] = nb;
                nav.Controls.Add(nb);
            }
            f.Controls.Add(pages);
            f.Controls.Add(nav);
            Theme.Apply(f);   // Seiten koennen vor dem ersten Oeffnen das Design gewechselt haben
            ShowAnalysePage(analysePage);
            f.Load += delegate
            {
                Theme.ApplyWindow(f);
                Theme.ApplyScroll(dgIssues, issueDetail, dgPayload, payloadDetail, dgBoxEvents, boxEventDetail, tr064View, dgTr064Devices);
            };
            f.ResizeEnd += delegate
            {
                savedAnalyseBounds = f.WindowState == FormWindowState.Normal ? f.Bounds : f.RestoreBounds;
                SaveSettings();
            };
            f.FormClosing += delegate(object s, FormClosingEventArgs ev)
            {
                savedAnalyseBounds = f.WindowState == FormWindowState.Normal ? f.Bounds : f.RestoreBounds;
                SaveSettings();
                if (ev.CloseReason == CloseReason.UserClosing) { ev.Cancel = true; f.Hide(); }   // nur ausblenden, Inhalte bleiben
            };
        }

        private void ShowAnalysePage(int idx)
        {
            analysePage = idx;
            if (issuesTab != null) issuesTab.Visible = idx == 0;
            if (analysePayloadTab != null) analysePayloadTab.Visible = idx == 1;
            if (analyseNav != null)
                for (int i = 0; i < analyseNav.Length; i++)
                {
                    analyseNav[i].BackColor = i == idx ? Theme.SelBg : Theme.Bg;
                    analyseNav[i].ForeColor = i == idx ? Theme.SelFg : Theme.TextColor;
                }
        }

        private void OpenAnalyse(int page)
        {
            if (page >= 2) { ShowFbWindow(page - 2); return; }
            EnsureAnalyseForm();
            if (page >= 0) ShowAnalysePage(page);
            analyseForm.Text = Lang.T("Analysen - Probleme und Payload", "Analysis - issues and payload");
            analyseForm.Show();
            analyseForm.Activate();
            UiTick(this, EventArgs.Empty);   // sofort frisch fuellen
            FillBoxEventsGrid();
            FillTr064View();
        }

        [System.Runtime.InteropServices.DllImport("iphlpapi.dll")]
        private static extern int SendARP(int destIp, int srcIp, byte[] macAddr, ref int macAddrLen);

        [System.Runtime.InteropServices.DllImport("uxtheme.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        private static extern int SetWindowTheme(IntPtr hwnd, string app, string id);

        [System.Runtime.InteropServices.DllImport("dwmapi.dll", PreserveSig = true)]
        private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

        private void ApplyWindowTheme()
        {
            // Dunkle Titelleiste/Rahmen statt des hellen Windows-Standardrahmens
            if (!IsHandleCreated) return;
            try
            {
                IntPtr hwnd = Handle;
                int dark = Theme.Light ? 0 : 1;
                // Nur den Dunkelmodus setzen. Explizite CAPTION/TEXT-Farben machten
                // die Titelschrift in beiden Designs unsichtbar.
                DwmSetWindowAttribute(hwnd, 20, ref dark, 4);
            }
            catch { }
        }

        private void ApplyScrollTheme()
        {
            string theme = Theme.Light ? "Explorer" : "DarkMode_Explorer";
            foreach (Control c in new Control[] { dgFlows, dgDevs, txtLog, dgIssues, dgPayload, issueDetail })
                try { SetWindowTheme(c.Handle, theme, null); c.Invalidate(); } catch { }
        }

        private void ApplyTheme()
        {
            ApplyWindowTheme();
            Theme.Apply(this);
            if (statusLabel != null) statusLabel.ForeColor = Theme.Muted;
            if (dnsLabel != null) { dnsLabel.BackColor = Theme.Card; dnsLabel.ForeColor = Theme.Muted; }
            if (txtLog != null) txtLog.BackColor = Theme.Input;
            if (tr064Split != null)
            {
                tr064Split.BackColor = Theme.Card;
                tr064Split.Panel1.BackColor = Theme.Card;
                tr064Split.Panel2.BackColor = Theme.Card;
            }
            if (tr064Tab != null)
                foreach (Control c in tr064Tab.Controls)
                    if (c is Panel) c.BackColor = Theme.Card;
            if (dgTr064Devices != null) Theme.Apply(dgTr064Devices);
            if (profileForm != null && !profileForm.IsDisposed) profileForm.ApplyTheme();
            if (analyseForm != null && !analyseForm.IsDisposed)
            {
                analyseForm.BackColor = Theme.Bg;
                analyseForm.ForeColor = Theme.TextColor;
                Theme.Apply(analyseForm);
                Theme.ApplyWindow(analyseForm);
                ShowAnalysePage(analysePage);
                if (analysePages != null) analysePages.BackColor = Theme.Bg;
                Theme.ApplyScroll(dgIssues, issueDetail, dgPayload, payloadDetail, dgBoxEvents, boxEventDetail, tr064View, dgTr064Devices);
                analyseForm.Invalidate(true);
            }
            if (fbForm != null && !fbForm.IsDisposed)
            {
                fbForm.BackColor = Theme.Bg;
                fbForm.ForeColor = Theme.TextColor;
                Theme.Apply(fbForm);
                Theme.ApplyWindow(fbForm);
                ShowFbPage(fbPage);
                Theme.ApplyScroll(dgBoxEvents, boxEventDetail, tr064View, dgTr064Devices);
                fbForm.Invalidate(true);
            }
        }

        private void ApplyIfaceList(string[] list)
        {
            if (list == null || list.Length == 0) return;
            string selected = cmbIface.SelectedItem != null ? cmbIface.SelectedItem.ToString() : savedIface;
            cmbIface.Items.Clear();
            foreach (string i in list) cmbIface.Items.Add(i);
            if (!string.IsNullOrEmpty(selected) && cmbIface.Items.Contains(selected)) cmbIface.SelectedItem = selected;
            else if (cmbIface.Items.Contains("all (3-0)")) cmbIface.SelectedItem = "all (3-0)";
            else if (cmbIface.Items.Count > 0) cmbIface.SelectedIndex = 0;
        }

        // Texte werden bei der Erstellung registriert und beim Sprachwechsel aktualisiert
        private void SetText(Control c, string de, string en)
        {
            c.Text = Lang.T(de, en);
            langActions.Add(delegate { c.Text = Lang.T(de, en); });
        }

        private void SetHeader(DataGridView g, int i, string de, string en)
        {
            g.Columns[i].HeaderText = Lang.T(de, en);
            langActions.Add(delegate { g.Columns[i].HeaderText = Lang.T(de, en); });
        }

        private void SetTip(ToolTip tip, Control c, string de, string en)
        {
            tip.SetToolTip(c, Lang.T(de, en));
            langActions.Add(delegate { tip.SetToolTip(c, Lang.T(de, en)); });
        }

        // HTML-Export der Verbindungen und der Verteilung (nur lokal, kein Webserver)
        // Box-Stammdaten fuer den Kopf aller HTML-Exporte
        private string BoxInfoHtml()
        {
            StringBuilder s = new StringBuilder();
            if (!string.IsNullOrEmpty(boxModelName)) s.Append(WebUtility.HtmlEncode(boxModelName));
            if (!string.IsNullOrEmpty(boxFirmware))
            {
                if (s.Length > 0) s.Append(" · ");
                s.Append(WebUtility.HtmlEncode(boxFirmware));
            }
            if (!string.IsNullOrEmpty(boxSerial))
            {
                if (s.Length > 0) s.Append(" · ");
                s.Append(WebUtility.HtmlEncode(boxSerial));
            }
            if (!string.IsNullOrEmpty(boxIpText))
            {
                if (s.Length > 0) s.Append(" · ");
                s.Append("IP ").Append(WebUtility.HtmlEncode(boxIpText));
            }
            return s.Length > 0 ? "<p style=\"color:#64748b;font-size:12px;margin:6px 0\">" + s + "</p>" : "";
        }

        private void ExportHtml()
        {
            try
            {
                string dir = Path.GetDirectoryName(settingsPath);
                string path = Path.Combine(dir, "verbindungen_" + DateTime.Now.ToString("yyyyMMdd_HHmmss", De) + ".html");
                StringBuilder h = new StringBuilder();
                h.AppendLine("<!doctype html><html lang=\"de\"><head><meta charset=\"utf-8\">");
                h.AppendLine("<title>FBLM - " + Lang.T("Verbindungen", "Connections") + "</title>");
                string bg = Theme.Light ? "#f5f7fa" : "#0b1524";
                string fg = Theme.Light ? "#1e293b" : "#e8f0fc";
                string border = Theme.Light ? "#cbd5e1" : "#26405c";
                string thBg = Theme.Light ? "#e7edf4" : "#16283f";
                string even = Theme.Light ? "#ffffff" : "#101e31";
                h.AppendLine("<style>body{font-family:'Segoe UI',Arial;background:" + bg + ";color:" + fg + ";margin:20px}" +
                             "table{border-collapse:collapse;width:100%}th,td{border:1px solid " + border + ";padding:5px;text-align:left}" +
                             "th{background:" + thBg + "}tr:nth-child(even){background:" + even + "}</style></head><body>");
                h.AppendLine("<h2>FBLM - " + Lang.T("Verbindungen", "Connections") + " - " +
                             DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss", De) + "</h2>");
                h.AppendLine(BoxInfoHtml());
                string iface = cmbIface != null && cmbIface.SelectedItem != null ?
                    cmbIface.SelectedItem.ToString() : savedIface;
                if (!string.IsNullOrEmpty(iface))
                    h.AppendLine("<p>" + WebUtility.HtmlEncode(
                        Lang.T("Schnittstelle", "Interface") + ": " + iface) + "</p>");
                if (dnsLabel != null && !string.IsNullOrEmpty(dnsLabel.Text))
                    h.AppendLine("<p>" + WebUtility.HtmlEncode(dnsLabel.Text) + "</p>");
                if (pctLabels != null)
                {
                    h.Append("<p>");
                    foreach (Label l in pctLabels) h.Append(WebUtility.HtmlEncode(l.Text)).Append(" &nbsp; ");
                    h.AppendLine("</p>");
                }
                h.AppendLine("<table><tr>");
                foreach (DataGridViewColumn c in dgFlows.Columns)
                    h.Append("<th>").Append(WebUtility.HtmlEncode(c.HeaderText)).Append("</th>");
                h.AppendLine("</tr>");
                foreach (DataGridViewRow r in dgFlows.Rows)
                {
                    h.Append("<tr>");
                    foreach (DataGridViewCell cell in r.Cells)
                    {
                        object v = cell.FormattedValue ?? cell.Value;
                        h.Append("<td>").Append(WebUtility.HtmlEncode(v == null ? "" : v.ToString())).Append("</td>");
                    }
                    h.AppendLine("</tr>");
                }
                h.AppendLine("</table></body></html>");
                File.WriteAllText(path, h.ToString(), Encoding.UTF8);
                Status(Lang.T("HTML-Export gespeichert: ", "HTML export saved: ") + path);
            }
            catch (Exception ex) { Status(Lang.T("Export fehlgeschlagen: ", "Export failed: ") + ex.Message); }
        }

        // Verbindungsziele aus dem Geraeteprofil als HTML-Datei
        public string ExportProfileConnections(string ip, List<string[]> rows)
        {
            try
            {
                string dir = Path.GetDirectoryName(settingsPath);
                string safe = Regex.Replace(LabelOf(ip) ?? ip, "[^A-Za-z0-9_-]", "_");
                string path = Path.Combine(dir, "geraet_" + CutName(safe, 40) + "_" +
                    DateTime.Now.ToString("yyyyMMdd_HHmmss", De) + ".html");
                StringBuilder h = new StringBuilder();
                h.AppendLine("<!doctype html><html lang=\"de\"><head><meta charset=\"utf-8\">");
                h.AppendLine("<title>FBLM - " + WebUtility.HtmlEncode(LabelOf(ip)) + "</title>");
                string bg = Theme.Light ? "#f5f7fa" : "#0b1524";
                string fg = Theme.Light ? "#1e293b" : "#e8f0fc";
                string border = Theme.Light ? "#cbd5e1" : "#26405c";
                string thBg = Theme.Light ? "#e7edf4" : "#16283f";
                h.AppendLine("<style>body{font-family:'Segoe UI',Arial;background:" + bg + ";color:" + fg + ";margin:20px}" +
                    "table{border-collapse:collapse;width:100%}th,td{border:1px solid " + border +
                    ";padding:5px;text-align:left}th{background:" + thBg + "}</style></head><body>");
                h.AppendLine("<h2>FBLM - " + WebUtility.HtmlEncode(LabelOf(ip)) + " (" +
                    WebUtility.HtmlEncode(ip) + ") - " +
                    DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss", De) + "</h2>");
                h.AppendLine(BoxInfoHtml());
                h.AppendLine("<p>" + WebUtility.HtmlEncode(rows.Count + " " +
                    Lang.T("Verbindungsziele", "destinations")) + "</p><table><tr>");
                string[] heads = { Lang.T("Ziel", "Destination"), "IP", Lang.T("Kategorie", "Category"),
                    Lang.T("Protokoll", "Protocol"), Lang.T("↑ Upload", "↑ Upload"),
                    Lang.T("↓ Download", "↓ Download"), Lang.T("Pakete", "Packets"),
                    Lang.T("Land", "Country"), Lang.T("Zuletzt", "Last") };
                for (int c = 0; c < heads.Length; c++)
                    h.Append("<th>").Append(WebUtility.HtmlEncode(heads[c])).Append("</th>");
                h.AppendLine("</tr>");
                foreach (string[] r in rows)
                {
                    h.Append("<tr>");
                    for (int c = 0; c < heads.Length; c++)
                        h.Append("<td>").Append(WebUtility.HtmlEncode(c < r.Length ? r[c] : "")).Append("</td>");
                    h.AppendLine("</tr>");
                }
                h.AppendLine("</table></body></html>");
                File.WriteAllText(path, h.ToString(), Encoding.UTF8);
                Status(Lang.T("HTML-Export gespeichert: ", "HTML export saved: ") + path);
                return path;
            }
            catch (Exception ex)
            {
                Status(Lang.T("Export fehlgeschlagen: ", "Export failed: ") + ex.Message);
                return null;
            }
        }

        private static string CutName(string s, int max)
        {
            return s.Length > max ? s.Substring(0, max) : s;
        }

        // Redigierte Payload-Eintraege als HTML-Karten (hell/dunkel je nach Design)
        private static string CellText(DataGridViewRow r, int i)
        {
            object v = r.Cells[i].FormattedValue ?? r.Cells[i].Value;
            return v == null ? "" : v.ToString();
        }

        private void ExportPayloadHtml()
        {
            try
            {
                string dir = Path.GetDirectoryName(settingsPath);
                string path = Path.Combine(dir, "payload_" + DateTime.Now.ToString("yyyyMMdd_HHmmss", De) + ".html");
                StringBuilder h = new StringBuilder();
                string bg = Theme.Light ? "#f5f7fa" : "#0b1524";
                string fg = Theme.Light ? "#1e293b" : "#e8f0fc";
                string card = Theme.Light ? "#ffffff" : "#101e31";
                string border = Theme.Light ? "#cbd5e1" : "#26405c";
                string accent = Theme.Light ? "#e7edf4" : "#16283f";
                string muted = Theme.Light ? "#5b6b7f" : "#8fa8c7";
                h.AppendLine("<!doctype html><html lang=\"de\"><head><meta charset=\"utf-8\">");
                h.AppendLine("<title>FBLM - " + Lang.T("Payload", "Payload") + "</title>");
                h.AppendLine("<style>body{font-family:'Segoe UI',Arial;background:" + bg + ";color:" + fg +
                             ";margin:24px auto;max-width:1080px;line-height:1.45}" +
                             "h2{margin:0 0 4px 0;font-size:20px}" +
                             ".sum{color:" + muted + ";margin:6px 0 20px 0;font-size:13px}" +
                             ".card{background:" + card + ";border:1px solid " + border + ";border-radius:10px;" +
                             "margin:0 0 16px 0;overflow:hidden;box-shadow:0 1px 3px rgba(0,0,0,.12)}" +
                             ".head{background:" + accent + ";padding:8px 16px;font-size:14px;border-bottom:1px solid " + border + "}" +
                             ".art{display:inline-block;padding:1px 10px;margin-left:8px;border-radius:10px;font-size:12px;font-weight:bold;" +
                             "border:1px solid " + border + ";background:" + bg + "}" +
                             ".warn{color:#dc2626;font-weight:bold;font-size:13px;margin-left:10px}" +
                             ".meta{color:" + muted + ";padding:7px 16px 0 16px;font-size:12px}" +
                             ".det{padding:2px 16px 9px 16px;font-size:13px}" +
                             "pre{white-space:pre-wrap;word-break:break-word;font-family:Consolas,monospace;font-size:12px;" +
                             "margin:0;padding:10px 16px 12px 16px;border-top:1px dashed " + border + "}" +
                             "</style></head><body>");
                h.AppendLine("<h2>FBLM - " + Lang.T("Payload", "Payload") + "</h2>");
                h.AppendLine(BoxInfoHtml());
                h.AppendLine("<p class=\"sum\">" + WebUtility.HtmlEncode(
                    DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss", De) + " · " + Lang.T(
                    "Sensible Felder sind entfernt (Zähler bei Redakt.). Nichts wurde geloggt oder gespeichert.",
                    "Sensitive fields are removed (count at Redact.). Nothing was logged or stored.")) + "</p>");
                if (dgPayload.Rows.Count == 0)
                {
                    h.AppendLine("<p class=\"sum\">" + WebUtility.HtmlEncode(Lang.T(
                        "Keine Einträge — ist 'Payload' oben aktiviert?", "No entries - is 'Payload' enabled above?")) + "</p>");
                }
                foreach (DataGridViewRow r in dgPayload.Rows)
                {
                    string[] tag = r.Tag as string[];
                    string von = CellText(r, 1), nach = CellText(r, 2), art = CellText(r, 3),
                            det = CellText(r, 4), warn = CellText(r, 5), red = CellText(r, 6);
                    h.Append("<div class=\"card\"><div class=\"head\"><b>")
                     .Append(WebUtility.HtmlEncode(von)).Append(" → ").Append(WebUtility.HtmlEncode(nach)).Append("</b>");
                    if (art.Length > 0) h.Append("<span class=\"art\">").Append(WebUtility.HtmlEncode(art)).Append("</span>");
                    if (warn.Length > 0) h.Append("<span class=\"warn\">⚠ ").Append(WebUtility.HtmlEncode(warn)).Append("</span>");
                    h.Append("</div>");
                    StringBuilder meta = new StringBuilder(CellText(r, 0));
                    if (red.Length > 0) meta.Append(" · ").Append(Lang.T("Redaktionen", "Redactions")).Append(": ").Append(red);
                    h.Append("<div class=\"meta\">").Append(WebUtility.HtmlEncode(meta.ToString())).Append("</div>");
                    if (det.Length > 0) h.Append("<div class=\"det\">").Append(WebUtility.HtmlEncode(det)).Append("</div>");
                    if (tag != null && tag.Length > 6 && tag[6].Length > 0)
                        h.Append("<div class=\"det\">").Append(WebUtility.HtmlEncode(tag[6]).Replace("\n", "<br>")).Append("</div>");
                    string content = tag != null && tag.Length > 1 ? tag[1] : "";
                    if (content.Length > 0) h.Append("<pre>").Append(WebUtility.HtmlEncode(content)).Append("</pre>");
                    h.AppendLine("</div>");
                }
                h.AppendLine("</body></html>");
                File.WriteAllText(path, h.ToString(), Encoding.UTF8);
                if (payloadExportPath != null) payloadExportPath.Text = path;
                Status(Lang.T("Payload-Export gespeichert: ", "Payload export saved: ") + path);
            }
            catch (Exception ex) { Status(Lang.T("Export fehlgeschlagen: ", "Export failed: ") + ex.Message); }
        }

        // Erkannte Probleme als HTML (hell/dunkel je nach Design)
        private void ExportProblemeHtml()
        {
            try
            {
                string dir = Path.GetDirectoryName(settingsPath);
                string path = Path.Combine(dir, "probleme_" + DateTime.Now.ToString("yyyyMMdd_HHmmss", De) + ".html");
                StringBuilder h = new StringBuilder();
                string bg = Theme.Light ? "#f5f7fa" : "#0b1524";
                string fg = Theme.Light ? "#1e293b" : "#e8f0fc";
                string card = Theme.Light ? "#ffffff" : "#101e31";
                string border = Theme.Light ? "#cbd5e1" : "#26405c";
                string accent = Theme.Light ? "#e7edf4" : "#16283f";
                string muted = Theme.Light ? "#5b6b7f" : "#8fa8c7";
                h.AppendLine("<!doctype html><html lang=\"de\"><head><meta charset=\"utf-8\">");
                h.AppendLine("<title>FBLM - " + Lang.T("Probleme", "Issues") + "</title>");
                h.AppendLine("<style>body{font-family:'Segoe UI',Arial;background:" + bg + ";color:" + fg +
                             ";margin:24px auto;max-width:1080px;line-height:1.45}" +
                             "h2{margin:0 0 4px 0;font-size:20px}" +
                             ".sum{color:" + muted + ";margin:6px 0 20px 0;font-size:13px}" +
                             ".card{background:" + card + ";border:1px solid " + border + ";border-radius:10px;" +
                             "margin:0 0 12px 0;overflow:hidden;box-shadow:0 1px 3px rgba(0,0,0,.12)}" +
                             ".head{background:" + accent + ";padding:7px 16px;font-size:13px;border-bottom:1px solid " + border + "}" +
                             ".art{display:inline-block;padding:1px 10px;margin-right:8px;border-radius:10px;font-size:12px;font-weight:bold;" +
                             "border:1px solid " + border + ";background:" + bg + "}" +
                             ".msg{padding:9px 16px 11px 16px;font-size:13.5px;white-space:pre-wrap;word-break:break-word}" +
                             "</style></head><body>");
                h.AppendLine("<h2>FBLM - " + Lang.T("Probleme", "Issues") + "</h2>");
                h.AppendLine(BoxInfoHtml());
                h.AppendLine("<p class=\"sum\">" + WebUtility.HtmlEncode(
                    DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss", De) + " · " +
                    issues.Count + " " + Lang.T("Einträge", "entries")) + "</p>");
                if (issues.Count == 0)
                    h.AppendLine("<p class=\"sum\">" + WebUtility.HtmlEncode(Lang.T(
                        "Keine Probleme erkannt", "No issues detected")) + "</p>");
                for (int i = issues.Count - 1; i >= 0; i--)
                {
                    string[] it = issues[i];
                    string artCss = it[1] == "Fehler" ? "color:#dc2626;font-weight:bold" : "color:#d09922;font-weight:bold";
                    h.Append("<div class=\"card\"><div class=\"head\"><span class=\"art\" style=\"").Append(artCss)
                     .Append("\">").Append(WebUtility.HtmlEncode(Lang.Art(it[1]))).Append("</span>")
                     .Append(WebUtility.HtmlEncode(it[0])).Append("</div>");
                    h.Append("<div class=\"msg\">").Append(WebUtility.HtmlEncode(it[2])).Append("</div>");
                    h.AppendLine("</div>");
                }
                h.AppendLine("</body></html>");
                File.WriteAllText(path, h.ToString(), Encoding.UTF8);
                if (issuesExportPath != null) issuesExportPath.Text = path;
                Status(Lang.T("Probleme-Export gespeichert: ", "Issues export saved: ") + path);
            }
            catch (Exception ex) { Status(Lang.T("Export fehlgeschlagen: ", "Export failed: ") + ex.Message); }
        }

        // FB-Ereignisse als HTML (hell/dunkel)
        private void ExportBoxEventsHtml()
        {
            try
            {
                string dir = Path.GetDirectoryName(settingsPath);
                string path = Path.Combine(dir, "fb_ereignisse_" + DateTime.Now.ToString("yyyyMMdd_HHmmss", De) + ".html");
                StringBuilder h = new StringBuilder();
                string bg = Theme.Light ? "#f5f7fa" : "#0b1524";
                string fg = Theme.Light ? "#1e293b" : "#e8f0fc";
                string card = Theme.Light ? "#ffffff" : "#101e31";
                string border = Theme.Light ? "#cbd5e1" : "#26405c";
                string accent = Theme.Light ? "#e7edf4" : "#16283f";
                string muted = Theme.Light ? "#5b6b7f" : "#8fa8c7";
                h.AppendLine("<!doctype html><html lang=\"de\"><head><meta charset=\"utf-8\">");
                h.AppendLine("<title>FBLM - " + Lang.T("FB-Ereignisse", "Box events") + "</title>");
                h.AppendLine("<style>body{font-family:'Segoe UI',Arial;background:" + bg + ";color:" + fg +
                    ";margin:24px auto;max-width:1080px;line-height:1.45}h2{font-size:20px;margin:0 0 4px}" +
                    ".sum{color:" + muted + ";margin:6px 0 20px;font-size:13px}" +
                    ".card{background:" + card + ";border:1px solid " + border + ";border-radius:10px;margin:0 0 12px;padding:10px 16px}" +
                    ".head{color:" + muted + ";font-size:12px;border-bottom:1px solid " + border + ";padding-bottom:6px;margin-bottom:7px}" +
                    ".art{display:inline-block;padding:1px 10px;margin-right:8px;border-radius:10px;font-size:12px;font-weight:bold;background:" + accent + "}" +
                    ".msg{font-size:13.5px;white-space:pre-wrap;word-break:break-word}" +
                    "</style></head><body>");
                h.AppendLine("<h2>FBLM - " + Lang.T("FB-Ereignisse", "Box events") + "</h2>");
                h.AppendLine(BoxInfoHtml());
                h.AppendLine("<p class=\"sum\">" + WebUtility.HtmlEncode(DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss", De) +
                    " · " + boxEvents.Count + " " + Lang.T("Einträge", "entries")) + "</p>");
                foreach (string[] ev in boxEvents)
                {
                    h.Append("<div class=\"card\"><div class=\"head\"><span class=\"art\">")
                     .Append(WebUtility.HtmlEncode(ev[1])).Append("</span>")
                     .Append(WebUtility.HtmlEncode(ev[0])).Append("</div>");
                    h.Append("<div class=\"msg\">").Append(WebUtility.HtmlEncode(ev[2])).Append("</div></div>");
                }
                h.AppendLine("</body></html>");
                File.WriteAllText(path, h.ToString(), Encoding.UTF8);
                if (eventsExportPath != null) eventsExportPath.Text = path;
                Status(Lang.T("Ereignis-Export gespeichert: ", "Events export saved: ") + path);
            }
            catch (Exception ex) { Status(Lang.T("Export fehlgeschlagen: ", "Export failed: ") + ex.Message); }
        }

        // TR-064-Werte als HTML (hell/dunkel)
        private void ExportTr064Html()
        {
            try
            {
                string dir = Path.GetDirectoryName(settingsPath);
                string path = Path.Combine(dir, "tr064_" + DateTime.Now.ToString("yyyyMMdd_HHmmss", De) + ".html");
                StringBuilder h = new StringBuilder();
                string bg = Theme.Light ? "#f5f7fa" : "#0b1524";
                string fg = Theme.Light ? "#1e293b" : "#e8f0fc";
                string border = Theme.Light ? "#cbd5e1" : "#26405c";
                string thBg = Theme.Light ? "#e7edf4" : "#16283f";
                h.AppendLine("<!doctype html><html lang=\"de\"><head><meta charset=\"utf-8\">");
                h.AppendLine("<title>FBLM - TR-064</title>");
                h.AppendLine("<style>body{font-family:'Segoe UI',Arial;background:" + bg + ";color:" + fg + ";margin:20px}" +
                    "table{border-collapse:collapse;width:100%}th,td{border:1px solid " + border +
                    ";padding:5px;text-align:left;vertical-align:top}th{background:" + thBg +
                    "}pre{white-space:pre-wrap;word-break:break-word;margin:0;font-family:Consolas,monospace;font-size:12px}" +
                    "</style></head><body>");
                h.AppendLine("<h2>FBLM - TR-064</h2>");
                h.AppendLine(BoxInfoHtml());
                h.AppendLine("<p>" +
                    WebUtility.HtmlEncode(DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss", De) + " · " +
                    tr064Rows.Count + " " + Lang.T("Werte", "values")) + "</p>");
                Dictionary<string, string> blocks = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (string[] r in tr064Rows)
                    if (r[0] == "SPERREN") blocks[r[1]] = r[2];
                List<string[]> deviceRows = new List<string[]>();
                foreach (string[] r in tr064Rows)
                    if (r[0] == "GERAETELISTE") deviceRows.Add(DeviceFields(r, blocks));
                if (deviceRows.Count > 0)
                {
                    h.Append("<h3>").Append(Lang.T("Geräte", "Devices")).Append("</h3><table><tr>");
                    foreach (string col in new string[] { Lang.T("Name", "Name"), "IP", "MAC",
                              Lang.T("Profil", "Profile"), "WAN",
                              Lang.T("Anbindung", "Connection"), "Band",
                              Lang.T("Tempo", "Speed"), Lang.T("WLAN-Details", "Wi-Fi details") })
                        h.Append("<th>").Append(WebUtility.HtmlEncode(col)).Append("</th>");
                    h.AppendLine("</tr>");
                    foreach (string[] v in deviceRows)
                    {
                        h.Append("<tr>");
                        foreach (string field in v)
                            h.Append("<td>").Append(WebUtility.HtmlEncode(field)).Append("</td>");
                        h.AppendLine("</tr>");
                    }
                    h.AppendLine("</table>");
                }
                h.AppendLine("<h3>").Append(Lang.T("Weitere Werte", "Other values")).Append("</h3><table><tr>");
                h.Append("<th>").Append(Lang.T("Bereich", "Area")).Append("</th><th>")
                 .Append(Lang.T("Name", "Name")).Append("</th><th>")
                 .Append(Lang.T("Wert", "Value")).Append("</th></tr>");
                foreach (string[] r in tr064Rows)
                {
                    if (r[0] == "GERAETELISTE" || r[0] == "SPERREN") continue;
                    h.Append("<tr><td>").Append(WebUtility.HtmlEncode(r[0])).Append("</td><td>")
                     .Append(WebUtility.HtmlEncode(r[1])).Append("</td><td><pre>")
                     .Append(WebUtility.HtmlEncode(r[2])).Append("</pre></td></tr>");
                }
                h.AppendLine("</table></body></html>");
                File.WriteAllText(path, h.ToString(), Encoding.UTF8);
                if (tr064ExportPath != null) tr064ExportPath.Text = path;
                Status(Lang.T("TR-064-Export gespeichert: ", "TR-064 export saved: ") + path);
            }
            catch (Exception ex) { Status(Lang.T("Export fehlgeschlagen: ", "Export failed: ") + ex.Message); }
        }

        private void ApplyLanguage()
        {
            foreach (Action a in langActions) a();
            UpdateBoxCompact();
            UpdateTitle();
            if (profileForm != null && !profileForm.IsDisposed) profileForm.ApplyLanguage();
        }

        private void AddField(FlowLayoutPanel p, string de, string en, Control c)
        {
            Panel box = new Panel { Width = c.Width + 8, Height = 48, Margin = new Padding(2, 2, 8, 0) };
            Label l = new Label { Text = Lang.T(de, en), Dock = DockStyle.Top, ForeColor = Theme.Muted, Font = new Font("Segoe UI", 8), Height = 16, Tag = "muted" };
            langActions.Add(delegate { l.Text = Lang.T(de, en); });
            c.Location = new Point(2, 20);
            box.Controls.Add(c);
            box.Controls.Add(l);
            p.Controls.Add(box);
        }

        private Label Kpi(FlowLayoutPanel p, string de, string en)
        {
            Panel box = new Panel { Width = 148, Height = 50, Margin = new Padding(0, 0, 8, 0), BackColor = PanelColor() };
            Label v = new Label { Text = "0", Dock = DockStyle.Top, Font = new Font("Segoe UI", 15.5f, FontStyle.Bold), Height = 34, Padding = new Padding(8, 1, 0, 0) };
            Label l = new Label
            {
                Text = Lang.T(de, en), Font = new Font("Segoe UI", 8), Dock = DockStyle.Bottom,
                ForeColor = Theme.Muted, Height = 16, Padding = new Padding(9, 0, 0, 1), Tag = "muted"
            };
            langActions.Add(delegate { l.Text = Lang.T(de, en); });
            box.Controls.Add(v);
            box.Controls.Add(l);
            p.Controls.Add(box);
            return v;
        }

        private static Panel PanelBox(Control c)
        {
            Panel p = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Card };
            c.Dock = DockStyle.Fill;
            p.Controls.Add(c);
            return p;
        }

        private Panel ChartBox(string de, string en, Control chart)
        {
            Panel p = new Panel { Dock = DockStyle.Fill, Padding = new Padding(0, 6, 8, 4) };
            Label l = new Label { Text = Lang.T(de, en), Dock = DockStyle.Top, ForeColor = Theme.TextColor, Font = new Font("Segoe UI", 10, FontStyle.Bold), Height = 16 };
            langActions.Add(delegate { l.Text = Lang.T(de, en); });
            chart.Dock = DockStyle.Fill;
            p.Controls.Add(chart);
            p.Controls.Add(l);
            return p;
        }

        private Panel BuildProtoStats()
        {
            pctLabels = new Label[8];
            Panel p = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Card, Padding = new Padding(12, 2, 6, 2) };
            TableLayoutPanel g = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 1, ColumnCount = 8, Margin = Padding.Empty };
            for (int i = 0; i < 8; i++) g.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 12.5f));
            g.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            for (int i = 0; i < 8; i++)
            {
                Panel row = new Panel { Dock = DockStyle.Fill, Margin = new Padding(0) };
                Label square = new Label { Width = 9, Height = 9, BackColor = Theme.ProtoColor(PctNames[i]), Location = new Point(0, 4) };
                Label text = new Label
                {
                    Text = PctNames[i] + "  0%", Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
                    ForeColor = Theme.TextColor, Location = new Point(14, 0), Size = new Size(120, 16)
                };
                pctLabels[i] = text;
                row.Controls.Add(square);
                row.Controls.Add(text);
                g.Controls.Add(row, i, 0);
            }
            p.Controls.Add(g);
            return p;
        }

        private static DataGridView MakeGrid(params string[] cols)
        {
            DataGridView g = new DataGridView();
            g.Dock = DockStyle.Fill;
            g.ReadOnly = true;
            g.AllowUserToAddRows = false;
            g.AllowUserToDeleteRows = false;
            g.RowHeadersVisible = false;
            g.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
            g.BackgroundColor = Theme.Card;
            g.GridColor = Theme.Grid;
            g.ForeColor = Theme.TextColor;
            g.DefaultCellStyle.BackColor = Theme.Card;
            g.DefaultCellStyle.ForeColor = Theme.TextColor;
            g.AllowUserToResizeColumns = true;
            g.ColumnHeadersDefaultCellStyle.BackColor = Theme.Card;
            g.ColumnHeadersDefaultCellStyle.ForeColor = Theme.TextColor;
            g.ColumnHeadersDefaultCellStyle.Font = new Font("Segoe UI", 9, FontStyle.Bold);
            g.EnableHeadersVisualStyles = false;
            foreach (string c in cols) g.Columns.Add(c, c);
            return g;
        }

        // ---------------- Login / Box-Kommunikation ----------------
        private static HttpWebRequest MakeRequest(string url, string sid, int timeout)
        {
            HttpWebRequest r = (HttpWebRequest)WebRequest.Create(url);
            r.Method = "GET";
            r.Timeout = timeout;
            r.ReadWriteTimeout = timeout;
            r.Proxy = null;
            r.KeepAlive = true;
            if (!string.IsNullOrEmpty(sid))
            {
                // Wichtig: neue FRITZOS-Generation erwartet den SID im Header
                r.Headers["Authorization"] = "AVM-SID " + sid;
                r.Headers["Client-Name"] = "FritzMonitor";
            }
            return r;
        }

        private static string GetText(string url, string sid, int timeout)
        {
            HttpWebRequest r = MakeRequest(url, sid, timeout);
            using (HttpWebResponse resp = (HttpWebResponse)r.GetResponse())
            using (StreamReader sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                return sr.ReadToEnd();
        }

        // data.lua erwartet POST mit Formulardaten (GET liefert keine Geraeteliste)
        private static string PostText(string url, string sid, string page, int timeout)
        {
            HttpWebRequest r = MakeRequest(url, sid, timeout);
            r.Method = "POST";
            r.ContentType = "application/x-www-form-urlencoded";
            byte[] data = Encoding.UTF8.GetBytes(
                "xhr=1&lang=de&page=" + Uri.EscapeDataString(page) + "&sid=" + Uri.EscapeDataString(sid));
            using (Stream req = r.GetRequestStream()) req.Write(data, 0, data.Length);
            using (HttpWebResponse resp = (HttpWebResponse)r.GetResponse())
            using (StreamReader sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                return sr.ReadToEnd();
        }

        // Ereignisse aus der Box-Oberflaeche (#/log) ueber data.lua?page=log holen
        private void LoadBoxEvents(string box, string sid)
        {
            try
            {
                string json = PostText(box + "/data.lua", sid, "log", 8000);
                List<string[]> parsed = new List<string[]>();
                try
                {
                    JavaScriptSerializer js = new JavaScriptSerializer();
                    js.MaxJsonLength = 8 * 1024 * 1024;
                    WalkBoxEvents(js.DeserializeObject(json), parsed, 0);
                }
                catch { }
                BeginInvoke(new Action(delegate
                {
                    boxEvents.Clear();
                    boxEvents.AddRange(parsed);
                    ApplyBoxConnectionInfo();
                    FillBoxEventsGrid();
                    UpdateTitle();
                }));
            }
            catch (Exception ex) { Log("FB-Ereignisse nicht lesbar: " + ex.Message); }
        }

        // FRITZOS-Versionen nennen die Felder unterschiedlich - daher generisch suchen
        private static void WalkBoxEvents(object node, List<string[]> res, int depth)
        {
            if (node == null || depth > 12 || res.Count >= 500) return;
            Dictionary<string, object> d = node as Dictionary<string, object>;
            if (d != null)
            {
                string rawDate = "", rawTime = "", art = "", text = "";
                foreach (KeyValuePair<string, object> kv in d)
                {
                    string v = kv.Value == null ? "" : kv.Value.ToString();
                    if (v.Length == 0) continue;
                    string k = kv.Key.ToLowerInvariant();
                    if (k == "date" || k == "datum") rawDate = v;
                    else if (k == "time" || k == "uhrzeit") rawTime = v;
                    else if (k == "timestamp" || k == "datetime") rawDate = v;
                    else if (k == "type" || k == "level" || k == "art" || k == "category" || k == "prio") art = v;
                    else if (k == "text" || k == "message" || k == "msg" || k == "description" || k == "ereignis") text = v;
                }
                if (text.Length > 0)
                    res.Add(new string[] { FormatBoxTime(rawDate, rawTime),
                        BoxEventCategory(art + " " + text),
                        text.Replace("FRITZ!Box", "FRITZBox").Replace("FRITZ!OS", "FRITZOS") });
                foreach (object v in d.Values) WalkBoxEvents(v, res, depth + 1);
            }
            else
            {
                IEnumerable<object> list = node as IEnumerable<object>;
                if (list != null) foreach (object v in list) WalkBoxEvents(v, res, depth + 1);
            }
        }

        // Sortierbare Zeit: Jahr zuerst (yyyy-MM-dd HH:mm:ss)
        private static string FormatBoxTime(string date, string time)
        {
            DateTime dt;
            string s = (date + " " + time).Trim();
            if (DateTime.TryParse(s, De, DateTimeStyles.None, out dt))
                return dt.ToString("yyyy-MM-dd HH:mm:ss", De);
            return s;
        }

        // Zeitpunkt und IP aus dem Box-Log: "... Internetverbindung wurde erfolgreich hergestellt. IP-Adresse: x"
        private void ApplyBoxConnectionInfo()
        {
            foreach (string[] ev in boxEvents)
            {
                if (ev[2].IndexOf("Internetverbindung wurde erfolgreich hergestellt", StringComparison.OrdinalIgnoreCase) < 0)
                    continue;
                Match ip = Regex.Match(ev[2], @"IP-Adresse:\s*(\d{1,3}(?:\.\d{1,3}){3})");
                if (ip.Success) publicIp = ip.Groups[1].Value;
                DateTime dt;
                if (!DateTime.TryParse(ev[0], De, DateTimeStyles.None, out dt))
                {
                    Match dat = Regex.Match(ev[0], @"\d{1,2}\.\d{1,2}\.\d{2,4}");
                    Match tim = Regex.Match(ev[0], @"\d{1,2}:\d{2}(?::\d{2})?");
                    if (dat.Success && tim.Success)
                        DateTime.TryParse(dat.Value + " " + tim.Value, De, DateTimeStyles.None, out dt);
                }
                if (dt != DateTime.MinValue) boxOnlineSince = dt;
                break;   // neueste Verbindung zuerst
            }
        }

        // Kategorien wie in der Box-Oberflaeche: Alle / Telefonie / Internetverbindung / USB-Geraete / WLAN / System
        private static string BoxEventCategory(string s)
        {
            string v = (s ?? "").ToLowerInvariant();
            if (v.Contains("usb")) return Lang.T("USB-Geräte", "USB devices");
            if (v.Contains("wlan") || v.Contains("wi-fi") || v.Contains("wifi") || v.Contains("wireless"))
                return Lang.T("WLAN", "Wi-Fi");
            if (v.Contains("telefon") || v.Contains("telephone") || v.Contains("ruf") || v.Contains("call") ||
                v.Contains("fax") || v.Contains("sip") || v.Contains("isdn"))
                return Lang.T("Telefonie", "Telephony");
            if (v.Contains("internet") || v.Contains("verbindung") || v.Contains("connection") ||
                v.Contains("wan") || v.Contains("dsl") || v.Contains("cable") || v.Contains("pppoe") || v.Contains("online"))
                return Lang.T("Internetverbindung", "Internet connection");
            return Lang.T("System", "System");
        }

        private string Login(string box, string user, string password)
        {
            // Exakt das Format, das mit der frueheren Version funktioniert hat:
            // EIN Versuch, Benutzername im Klartext im Parameter "user".
            // Mehrere Varianten hintereinander loesen bei der Box eine
            // Sperre wegen zu vieler Fehlversuche aus.
            blockSeconds = 0;
            string xml = GetText(box + "/login_sid.lua?version=2", null, 8000);
            Match m = Regex.Match(xml, "<Challenge>([^<]+)</Challenge>");
            if (!m.Success) throw new Exception("Keine Challenge von der Box (Antwort: " + xml.Substring(0, Math.Min(120, xml.Length)) + ")");
            string[] p = m.Groups[1].Value.Trim().Split('$');
            if (p.Length != 5 || p[0] != "2") throw new Exception("Challenge Format unbekannt: " + m.Groups[1].Value);
            byte[] h1 = Tools.Pbkdf2(Encoding.UTF8.GetBytes(password), Tools.Unhex(p[2]), int.Parse(p[1], CultureInfo.InvariantCulture), 32);
            byte[] h2 = Tools.Pbkdf2(h1, Tools.Unhex(p[4]), int.Parse(p[3], CultureInfo.InvariantCulture), 32);
            string response = p[4] + "$" + Tools.Hex(h2);

            // Die Box benutzt im Formular das Feld "username"; aeltere
            // Versionen lesen "user". Beide mit demselben Klartext-Wert
            // zu senden ist harmlos und funktioniert in beiden Faellen.
            string url = box + "/login_sid.lua?version=2&username=" + Uri.EscapeDataString(user) +
                         "&user=" + Uri.EscapeDataString(user) +
                         "&response=" + Uri.EscapeDataString(response);
            string xml2 = GetText(url, null, 8000);
            Match sidMatch = Regex.Match(xml2, "<SID>([^<]+)</SID>");
            if (!sidMatch.Success) throw new Exception("Keine SID in der Antwort - Anmeldung abgelehnt (Benutzer oder Passwort falsch, oder Box gesperrt)");
            string sid = sidMatch.Groups[1].Value;
            if (sid.Trim('0').Length == 0)
            {
                string raw = xml2.Replace("\r", " ").Replace("\n", " ");
                Match bt = Regex.Match(xml2, "<BlockTime>(\\d+)</BlockTime>");
                if (bt.Success) blockSeconds = int.Parse(bt.Groups[1].Value, CultureInfo.InvariantCulture);
                Log("Login abgelehnt. Challenge v" + p[0] + " iter " + p[1] + "/" + p[3] +
                    (bt.Success ? " BlockTime " + blockSeconds + "s" : "") +
                    ". Antwort: " + raw.Substring(0, Math.Min(260, raw.Length)));
                throw new Exception("Login abgelehnt — Antwort der Box im Log. Falls gesperrt: automatischer Versuch nach Ablauf.");
            }
            Log("Login erfolgreich (" + (user.Length > 0 ? "mit Benutzer" : "ohne Benutzer") + ")");
            return sid;
        }

        // Anzahl aktiver Geraete aus den Box-Daten, falls TR-064 Hosts1 nicht erreichbar ist
        private void TryBoxDeviceCount(string json)
        {
            if (string.IsNullOrEmpty(json)) return;
            Match n = Regex.Match(json, "\"([^\"]*activ[^\"]*)\"\\s*:\\s*(\\d{1,3})", RegexOptions.IgnoreCase);
            int count;
            if (n.Success && int.TryParse(n.Groups[2].Value, out count) && count > 0 && count < 300)
            {
                boxActiveCount = count;
                return;
            }
            HashSet<string> found = new HashSet<string>();
            foreach (Match m in Regex.Matches(json, "([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})"))
                found.Add(m.Groups[1].Value.ToUpperInvariant());
            if (found.Count > boxActiveCount) boxActiveCount = found.Count;
        }

        private void LoadDeviceNames(string box, string sid)
        {
            try
            {
                // data.lua braucht POST - mit GET kam nur 1 Name zurueck
                JavaScriptSerializer js = new JavaScriptSerializer();
                Dictionary<string, string> names = new Dictionary<string, string>();
                Dictionary<string, string> macs = new Dictionary<string, string>();
                string[] pages = { "net_dev_devices", "net_network", "net_devs" };
                foreach (string page in pages)
                {
                    try
                    {
                        string json = PostText(box + "/data.lua", sid, page, 8000);
                        TryBoxDeviceCount(json);
                        WalkNames(js.DeserializeObject(json), names, macs);
                        if (macs.Count == 0)
                        {
                            Match md = Regex.Match(json, "(?i)\"mac[^\"]*\"\\s*:\\s*\"([^\"]+)\"");
                            Log("MAC-Diagnose " + page + ": " + (md.Success ? md.Value.Substring(0, Math.Min(100, md.Value.Length)) :
                                "kein mac-Feld, JSON-Ausschnitt: " + json.Substring(0, Math.Min(200, json.Length))));
                        }
                        if (names.Count >= 3) break;
                    }
                    catch { }
                }
                // data.lua liefert nur die Overview-Seite: MACs ueber UPnP holen
                if (macs.Count == 0) LoadUpnpMacs(box, sid, macs);
                // Gespeicherte (auch manuell vergebene) Namen haben Vorrang
                Dictionary<string, string> merged = new Dictionary<string, string>(names);
                foreach (string[] kv in state.NamePairs()) merged[kv[0]] = kv[1];
                state.SetNames(merged);
                SaveNames();
                // MACs aus der Box (fuer Herstelleranzeige) - gespeicherte ergaenzen
                foreach (string[] kv in state.MacPairs())
                    if (!macs.ContainsKey(kv[0])) macs[kv[0]] = kv[1];
                state.SetMacs(macs);
                SaveMacs();
                Log("Gerätenamen geladen: " + merged.Count + " (Box + lokal), MACs: " + macs.Count);
            }
            catch (Exception ex) { Log("Gerätenamen nicht verfügbar: " + ex.Message); }
        }

        // MAC-Adressen ueber den FB-UPnP-Dienst LANDeviceConfig holen
        // Jede HTTP-Antwort auf Port 49000 bedeutet: UPnP ist aktiv (auch 400/500)
        private bool UpnpReachable(string box)
        {
            try
            {
                Uri u = new Uri(box);
                HttpWebRequest r = (HttpWebRequest)WebRequest.Create(u.Scheme + "://" + u.Host + ":49000/");
                r.Method = "GET"; r.Timeout = 2500; r.ReadWriteTimeout = 2500; r.Proxy = null;
                using (HttpWebResponse w = (HttpWebResponse)r.GetResponse()) { w.Close(); }
                return true;
            }
            catch (WebException we) { return we.Response != null; }
            catch { return false; }
        }

        private void LoadUpnpMacs(string box, string sid, Dictionary<string, string> macs)
        {
            upnpUnavailable = false;
            try
            {
                string soap = "<?xml version=\"1.0\"?>" +
                    "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">" +
                    "<s:Body><u:GetLandeviceList xmlns:u=\"urn:schemas-upnp-org:service:LANDeviceConfig:1\"/></s:Body></s:Envelope>";
                Uri u = new Uri(box);
                string upnp = u.Scheme + "://" + u.Host + ":49000";
                string[] urls = {
                    upnp + "/upnp/control/lanconfig",
                    upnp + "/upnp/control/lanconfig1",
                    box + "/upnp/control/lanconfig"
                };
                string resp = null;
                foreach (string url in urls)
                {
                    try
                    {
                        HttpWebRequest rq = (HttpWebRequest)WebRequest.Create(url);
                        rq.Method = "POST";
                        rq.Timeout = 5000; rq.ReadWriteTimeout = 5000; rq.Proxy = null;
                        rq.ContentType = "text/xml; charset=utf-8";
                        rq.Headers["SOAPACTION"] = "\"urn:schemas-upnp-org:service:LANDeviceConfig:1#GetLandeviceList\"";
                        if (!string.IsNullOrEmpty(sid)) rq.Headers["Authorization"] = "AVM-SID " + sid;
                        byte[] bd = Encoding.UTF8.GetBytes(soap);
                        using (Stream st = rq.GetRequestStream()) st.Write(bd, 0, bd.Length);
                        using (HttpWebResponse w = (HttpWebResponse)rq.GetResponse())
                        using (StreamReader sr = new StreamReader(w.GetResponseStream(), Encoding.UTF8))
                            resp = sr.ReadToEnd();
                        if (resp != null) break;
                    }
                    catch { }
                }
                if (resp == null)
                {
                    upnpUnavailable = !UpnpReachable(box);
                    Log(upnpUnavailable ? "UPnP-Dienst nicht erreichbar" : "UPnP-Dienst aktiv, Geraeteliste nicht auslesbar - MACs per ARP");
                    return;
                }
                string xml = System.Net.WebUtility.HtmlDecode(resp);
                foreach (Match m in Regex.Matches(xml, "(?is)<(?:LANDevice|device)>(.*?)</(?:LANDevice|device)>"))
                {
                    string blk = m.Groups[1].Value;
                    Match ma = Regex.Match(blk, "(?i)<MACAddress>([0-9A-Fa-f:.-]+)</MACAddress>");
                    if (!ma.Success) ma = Regex.Match(blk, "(?i)<MAC>([0-9A-Fa-f:.-]+)</MAC>");
                    Match ip = Regex.Match(blk, "(?i)<IPAddress>([\\d.]+)</IPAddress>");
                    if (!ip.Success) ip = Regex.Match(blk, "(?i)<IP>([\\d.]+)</IP>");
                    if (ma.Success && ip.Success && Regex.IsMatch(ip.Groups[1].Value, @"^\d{1,3}(\.\d{1,3}){3}$"))
                        macs[ip.Groups[1].Value] = ma.Groups[1].Value.Replace("-", ":").ToUpperInvariant();
                }
                if (macs.Count == 0)
                    Log("UPnP-MACs: keine Zuordnung in der Box-Antwort (" + xml.Length + " Zeichen) - MACs per ARP");
                else
                    Log("UPnP-MACs geladen: " + macs.Count);
            }
            catch (Exception ex)
            {
                upnpUnavailable = !UpnpReachable(box);
                Log(upnpUnavailable ? "UPnP-Dienst nicht erreichbar: " + ex.Message : "UPnP-Dienst aktiv, Geraeteliste nicht auslesbar - MACs per ARP");
            }
        }

        private static void WalkNames(object o, Dictionary<string, string> names, Dictionary<string, string> macs)
        {
            Dictionary<string, object> d = o as Dictionary<string, object>;
            if (d != null)
            {
                object name = null;
                d.TryGetValue("name", out name);
                if (name == null) d.TryGetValue("hostname", out name);
                if (name == null) d.TryGetValue("Name", out name);
                string ip = null;
                object ipv4;
                if (d.TryGetValue("ipv4", out ipv4))
                {
                    Dictionary<string, object> di = ipv4 as Dictionary<string, object>;
                    object x;
                    if (di != null && di.TryGetValue("ip", out x) && x != null) ip = x.ToString();
                    else if (ipv4 != null) ip = ipv4.ToString();
                }
                string[] ipKeys = { "ipv4_ip", "ip", "ipaddr", "ip_address", "addr" };
                for (int k = 0; ip == null && k < ipKeys.Length; k++)
                {
                    object x;
                    if (d.TryGetValue(ipKeys[k], out x) && x != null) ip = x.ToString();
                }
                if (name != null && ip != null && Regex.IsMatch(ip, @"^\d{1,3}(\.\d{1,3}){3}$")) names[ip] = name.ToString();
                if (ip != null)
                {
                    string[] macKeys = { "mac", "MAC", "macaddr", "mac_address", "macaddress", "hwaddr", "hwAddr" };
                    string mac = null;
                    foreach (string key in macKeys)
                    {
                        object mo;
                        if (!d.TryGetValue(key, out mo) || mo == null) continue;
                        Dictionary<string, object> md = mo as Dictionary<string, object>;
                        if (md != null)
                        {
                            object x = null;
                            if (md.TryGetValue("addr", out x) || md.TryGetValue("mac", out x) || md.TryGetValue("value", out x))
                                mac = x != null ? x.ToString() : null;
                        }
                        else mac = mo.ToString();
                        if (mac != null) break;
                    }
                    if (mac != null && Regex.IsMatch(mac, "^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$"))
                        macs[ip] = mac.Replace("-", ":").ToUpperInvariant();
                }
                foreach (object v in d.Values) WalkNames(v, names, macs);
                return;
            }
            System.Collections.IEnumerable list = o as System.Collections.IEnumerable;
            if (list != null && !(o is string))
                foreach (object v in list) WalkNames(v, names, macs);
        }

        private string[] DetectInterfaces(string box, string sid)
        {
            List<string> list = new List<string>();
            try
            {
                // Die neue Mitschnitt-Seite liefert die Start-Buttons mit den
                // gueltigen ifaceorminor-Werten (z. B. "3-19" fuer lan0).
                string html = GetText(box + "/capture.lua?sid=" + Uri.EscapeDataString(sid), sid, 8000);
                Dictionary<string, string> names = new Dictionary<string, string>();
                foreach (Match m in Regex.Matches(html, "<button[^>]*name=\"stop\"[^>]*value=\"([^\"]+)\"", RegexOptions.IgnoreCase))
                {
                    string[] p = m.Groups[1].Value.Split(';');
                    if (p.Length == 3)
                    {
                        string key = p[0] == "1" ? "1-" + p[2] : p[0] + "-" + p[1];
                        names[key] = p[2];
                    }
                }
                foreach (Match m in Regex.Matches(html, "<button[^>]*name=\"start\"[^>]*value=\"([^\"]+)\"", RegexOptions.IgnoreCase))
                {
                    string v = m.Groups[1].Value;
                    if (list.Contains(v)) continue;
                    string name;
                    list.Add(names.TryGetValue(v, out name) ? name + " (" + v + ")" : v);
                }
                // "all" bevorzugen: erfasst auch WLAN-Clients (dieser Rechner
                // ist per WLAN angebunden -> sein Traffic fehlt auf lan0).
                int best = list.FindIndex(x => x.StartsWith("all", StringComparison.OrdinalIgnoreCase));
                if (best < 0) best = list.FindIndex(x => x.StartsWith("lan0", StringComparison.OrdinalIgnoreCase));
                if (best > 0) { string first = list[best]; list.RemoveAt(best); list.Insert(0, first); }
                Log("Schnittstellen von der Box: " + list.Count + " (bevorzugt: " + list[0] + ")");
            }
            catch (Exception ex) { Log("Schnittstellenliste: " + ex.Message); }
            if (list.Count == 0) list.Add("lan0 (3-19)");
            return list.ToArray();
        }

        private static string IfaceValue(string item)
        {
            int i = item.LastIndexOf(" (");
            if (i > 0 && item.EndsWith(")")) return item.Substring(i + 2, item.Length - i - 3);
            return item;
        }

        private void AutoDetectBox()
        {
            Thread t = new Thread(new ThreadStart(delegate
            {
                string found = null;
                string env = Environment.GetEnvironmentVariable("FRITZ_URL");
                List<string> cands = new List<string>();
                if (!string.IsNullOrWhiteSpace(env)) cands.Add(env.TrimEnd('/'));
                cands.Add("http://fritzbox.local");
                cands.Add("http://fritz.box");
                cands.Add("http://192.168.178.1");
                foreach (string c in cands)
                {
                    try
                    {
                        string body = GetText(c + "/login_sid.lua?version=2", null, 3000);
                        if (body.Contains("<Challenge>")) { found = c; break; }
                    }
                    catch { }
                }
                if (found != null)
                {
                    // Benutzername von der Box uebernehmen (die Box nennt den
                    // zuletzt angemeldeten User in der Login-Antwort).
                    try
                    {
                        string body = GetText(found + "/login_sid.lua?version=2", null, 3000);
                        Match um = Regex.Match(body, "<User last=\"1\">([^<]+)</User>");
                        if (um.Success)
                        {
                            string user = um.Groups[1].Value;
                            BeginInvoke(new Action<string>(delegate(string v)
                            {
                                if (txtUser.Text.Length == 0) txtUser.Text = v;
                            }), user);
                            Log("Benutzer von der Box: " + user);
                        }
                    }
                    catch { }
                    try { BeginInvoke(new Action<string>(delegate(string v) { txtBox.Text = v; }), found); }
                    catch { }
                    // Box-IP lokal aus der Adresse/Hostname auflösen (kein Login nötig)
                    try
                    {
                        string host = new Uri(found).Host;
                        IPAddress ipa = Dns.GetHostAddresses(host).FirstOrDefault(a =>
                            a.AddressFamily == AddressFamily.InterNetwork && Tools.IsPrivate(a.ToString()));
                        if (ipa != null)
                            BeginInvoke(new Action<string>(delegate(string v)
                            {
                                boxIpText = v;
                                UpdateBoxCompact();
                                Log("FB-IP: " + v);
                            }), ipa.ToString());
                    }
                    catch { }
                    LoadBoxInfo(found);
                    LoadBoxUptime(found, null);
                }
            }));
            t.IsBackground = true;
            t.Start();
        }

        // ---------------- Box-Info (jason_boxinfo.xml) ----------------
        private string boxInfoText = "FB ...\nFRITZOS ...";
        private string boxIpText = "";
        private string boxModelName = "";
        private string boxFirmware = "";
        private string boxSerial = "";
        private DateTime boxOnlineSince = DateTime.MinValue;   // aus TR-064 NewUptime
        private int boxActiveCount;    // aktive Geraete laut Box (Hosts1)
        private string boxUptimeValue = "";
        private void UpdateBoxCompact()
        {
            if (lblBoxCompact == null) return;
            lblBoxCompact.Text = boxInfoText + (string.IsNullOrEmpty(boxIpText) ? "" :
                "\n" + Lang.T("FB-IP ", "Box IP ") + boxIpText);
        }

        private void LoadBoxInfo(string box)
        {
            try
            {
                string xml = GetText(box + "/jason_boxinfo.xml", null, 6000);
                string[] keys = { "Name", "HW", "Version", "Revision", "Serial", "OEM", "Annex", "Lab", "Flag", "UpdateConfig" };
                Dictionary<string, string> vals = new Dictionary<string, string>();
                for (int i = 0; i < keys.Length; i++)
                {
                    Match m = Regex.Match(xml, "<j:" + keys[i] + ">([^<]*)</j:" + keys[i] + ">");
                    vals[keys[i]] = m.Success ? m.Groups[1].Value : "";
                }
                BeginInvoke(new Action(delegate
                {
                    string name = vals.ContainsKey("Name") ? vals["Name"].Replace("FRITZ!Box", "FB") : "FB";
                    string ver = vals.ContainsKey("Version") ? vals["Version"] : "";
                    string[] vp = ver.Split('.');
                    if (vp.Length == 3)
                    {
                        int major;
                        int.TryParse(vp[1], out major);
                        ver = "FRITZOS " + major + "." + vp[2];
                    }
                    string rev = vals.ContainsKey("Revision") ? "  ·  Rev " + vals["Revision"] : "";
                    string serial = vals.ContainsKey("Serial") ? "S/N " + vals["Serial"] : "";
                    string hw = vals.ContainsKey("HW") ? "  ·  HW " + vals["HW"] : "";
                    boxModel = vals.ContainsKey("Name") ? vals["Name"] : "";
                    boxModelName = name;
                    boxFirmware = ver + rev;
                    boxSerial = serial;
                    boxInfoText = name + "\n" + ver + rev + "\n" + serial + hw;
                    UpdateBoxCompact();
                    string[] saved = null;
                    foreach (KeyValuePair<string, string[]> kv in ifacesByModel)
                        if (NormModel(kv.Key.Replace("ifaces_", "")) == NormModel(boxModel)) { saved = kv.Value; break; }
                    if (saved != null) ApplyIfaceList(saved);
                }));
            }
            catch (Exception ex) { Log("Box-Info: " + ex.Message); }
        }

        // Gesamtlaufzeit der Box aus /cgi-bin/system_status (Sekunden)
        private void LoadBoxUptime(string box, string sid)
        {
            try
            {
                List<string> urls = new List<string>();
                urls.Add(box + "/cgi-bin/system_status");
                if (!string.IsNullOrEmpty(sid))
                {
                    urls.Add(box + "/cgi-bin/system_status?sid=" + Uri.EscapeDataString(sid));
                    urls.Add(box + "/html/status/status.lua?sid=" + Uri.EscapeDataString(sid));
                }
                string value = null;
                foreach (string url in urls)
                {
                    string body = GetText(url, sid, 8000);
                    if (string.IsNullOrEmpty(body)) continue;
                    value = Tools.UptimeText(body, Lang.English);
                    if (value != null) break;
                }
                if (value == null) return;
                boxUptimeValue = value;
                try { BeginInvoke(new Action(UpdateTitle)); } catch { }
            }
            catch { }
        }

        // ---------------- Diagnose: neuen Capture-Endpunkt finden ----------------
        private void DiagnoseCapture(string box, string sid)
        {
            if (diagnosed) return;
            diagnosed = true;
            string[] paths = new string[]
            {
                "/?lp=cap&sid=" + Uri.EscapeDataString(sid),
                "/capture.lua?sid=" + Uri.EscapeDataString(sid),
                "/cgi-bin/capture.lua?interface=1-lan0&start=1&sid=" + Uri.EscapeDataString(sid),
                "/cgi-bin/capture_notimeout.lua?interface=1-lan0&start=1&sid=" + Uri.EscapeDataString(sid),
                "/api/v0/capture?sid=" + Uri.EscapeDataString(sid),
                "/api/v0/capture?interface=1-lan0&start=1&sid=" + Uri.EscapeDataString(sid),
                "/api/v0/capture/start?interface=1-lan0&sid=" + Uri.EscapeDataString(sid),
                "/api/v0/captures?sid=" + Uri.EscapeDataString(sid),
                "/cgi-bin/capture_notimeout.lua?interface=1-lan0&start=1&xhr=1&sid=" + Uri.EscapeDataString(sid)
            };
            foreach (string path in paths)
            {
                try
                {
                    HttpWebRequest r = MakeRequest(box + path, sid, 6000);
                    r.ReadWriteTimeout = 6000;
                    r.Headers["Client-Name"] = "WebGUI";
                    if (path.StartsWith("/api/")) r.ContentType = "application/json";
                    using (HttpWebResponse resp = (HttpWebResponse)r.GetResponse())
                    using (Stream s = resp.GetResponseStream())
                    {
                        MemoryStream ms = new MemoryStream();
                        byte[] chunk = new byte[8192];
                        int got;
                        while (ms.Length < 200000 && (got = s.Read(chunk, 0, chunk.Length)) > 0) ms.Write(chunk, 0, got);
                        byte[] buf = ms.ToArray();
                        string body = Encoding.UTF8.GetString(buf).Replace("\r", " ").Replace("\n", " ");
                        string scripts = "";
                        foreach (Match sm in Regex.Matches(body, "(?:src=[\"']|import\\(['\"]|from['\"])([^\"' ]+)", RegexOptions.IgnoreCase))
                        {
                            string src = sm.Groups[1].Value.Split('?')[0];
                            if (!scripts.Contains(src)) scripts += src + " ";
                        }
                        foreach (Match sm in Regex.Matches(body, "[\"'](/[^\"' ]*(?:capture|Capture)[^\"' ]*)[\"']", RegexOptions.IgnoreCase))
                        {
                            string src = sm.Groups[1].Value.Split('?')[0];
                            if (!scripts.Contains(src)) scripts += src + " ";
                        }
                        Log("DIAG " + path.Split('?')[0] + " -> HTTP " + (int)resp.StatusCode + " " + (resp.ContentType ?? "") +
                            (scripts.Length > 0 ? " SCRIPTS: " + scripts : "") +
                            " | " + body.Length + " Zeichen (Inhalt nicht geloggt)");
                    }
                }
                catch (Exception ex)
                {
                    string detail = ex.Message;
                    WebException we = ex as WebException;
                    if (we != null && we.Response != null) detail = "HTTP " + (int)((HttpWebResponse)we.Response).StatusCode;
                    Log("DIAG " + path.Split('?')[0] + " -> " + detail);
                }
            }

            // POST-Varianten (die neue API erwartet evtl. POST statt GET)
            string[][] posts = new string[][]
            {
                new string[] { "/api/v0/capture", "{\"interface\":\"1-lan0\",\"start\":true}" },
                new string[] { "/api/v0/capture/start", "{\"interface\":\"1-lan0\"}" },
                new string[] { "/cgi-bin/capture_notimeout.lua?sid=" + sid, "interface=1-lan0&start=1" }
            };
            foreach (string[] pp in posts)
            {
                try
                {
                    HttpWebRequest r = (HttpWebRequest)WebRequest.Create(box + pp[0]);
                    r.Method = "POST";
                    r.Timeout = 6000; r.ReadWriteTimeout = 6000; r.Proxy = null;
                    r.Headers["Authorization"] = "AVM-SID " + sid;
                    r.Headers["Client-Name"] = "WebGUI";
                    r.ContentType = pp[0].StartsWith("/api/") ? "application/json" : "application/x-www-form-urlencoded";
                    byte[] data = Encoding.UTF8.GetBytes(pp[1]);
                    r.ContentLength = data.Length;
                    using (Stream rs = r.GetRequestStream()) rs.Write(data, 0, data.Length);
                    using (HttpWebResponse resp = (HttpWebResponse)r.GetResponse())
                    using (Stream s = resp.GetResponseStream())
                    {
                        byte[] b = new byte[500];
                        int n = s.Read(b, 0, b.Length);
                        string body = Encoding.UTF8.GetString(b, 0, Math.Max(0, n)).Replace("\r", " ").Replace("\n", " ");
                        Log("DIAG POST " + pp[0].Split('?')[0] + " -> HTTP " + (int)resp.StatusCode + " " + (resp.ContentType ?? "") + " | " + body.Length + " Zeichen (Inhalt nicht geloggt)");
                    }
                }
                catch (Exception ex)
                {
                    string detail = ex.Message;
                    WebException we = ex as WebException;
                    if (we != null && we.Response != null) detail = "HTTP " + (int)((HttpWebResponse)we.Response).StatusCode;
                    Log("DIAG POST " + pp[0].Split('?')[0] + " -> " + detail);
                }
            }
        }

        // ---------------- Mitschnitt ----------------
        private sealed class CaptureArgs
        {
            public string Box;
            public string Sid;
            public string First;
            public string[] All;
        }

        private void StartCapture()
        {
            btnStart.Enabled = false;
            connecting = true;
            Status("Bitte warten — Verbindung zur Box wird aufgebaut …");
            string box = txtBox.Text.Trim().TrimEnd('/');
            if (box.Length == 0) { Status("Box-Adresse fehlt"); connecting = false; ResetStartButton(); return; }
            if (txtPw.Text.Length == 0) { Status("Bitte Box-Passwort eingeben"); connecting = false; ResetStartButton(); return; }
            string user = txtUser.Text.Trim();
            string pw = txtPw.Text;   // nur im Speicher, nie loggen
            box = BoxBaseUrl(box);
            tr064Loading = true;
            if (tr064View != null)
                tr064View.Text = Lang.T("Bitte warten – TR-064-Daten werden von der Box gelesen …",
                                        "Please wait – reading TR-064 data from the box …");
            if (dgTr064Devices != null) { dgTr064Devices.Rows.Clear(); dgTr064Devices.Refresh(); }
            // Anmeldung und Box-Abfragen laufen im Hintergrund, damit das Fenster
            // nicht einfriert (bei maximiertem Fenster sonst kurz „klein")
            Thread login = new Thread(new ThreadStart(delegate
            {
                try
                {
                    string sid = Login(box, user, pw);
                    string boxIp; long wanUptime; int boxActive;
                    ReadBoxWanInfo(box, sid, user, pw, out boxIp, out wanUptime, out boxActive);
                    LoadDeviceNames(box, sid);
                    LoadBoxUptime(box, sid);
                    string[] ifaces = DetectInterfaces(box, sid);
                    LoadBoxEvents(box, sid);
                    Thread trit = new Thread(new ThreadStart(delegate
                    {
                        try { LoadTr064Info(box, sid, user, pw); } catch { tr064Loading = false; }
                    }));
                    trit.IsBackground = true; trit.Start();
                    BeginInvoke(new Action(delegate { StartCaptureReady(box, sid, ifaces, boxIp); }));
                }
                catch (Exception ex)
                {
                    BeginInvoke(new Action(delegate { StartCaptureFailed(ex.Message); }));
                }
            }));
            login.IsBackground = true;
            login.Start();
        }

        private void StartCaptureReady(string box, string sid, string[] ifaces, string boxIp)
        {
            currentSid = sid;
            Log("Angemeldet - Sitzung aktiv");   // SID wird nie geloggt
            if (!string.IsNullOrEmpty(boxIp))
            {
                publicIp = boxIp;
                UpdateTitle();
                Log("WAN-IP (Box): " + boxIp);
            }
            if (ifaces != null && ifaces.Length > 0 && !string.IsNullOrEmpty(boxModel))
            {
                ifacesByModel[ModelKey()] = ifaces;
                SaveSettings();
            }
            string selected = savedIface.Length > 0 ? savedIface :
                (cmbIface.SelectedItem != null ? cmbIface.SelectedItem.ToString() : null);
            cmbIface.Items.Clear();
            foreach (string i in ifaces) cmbIface.Items.Add(i);
            if (selected != null && cmbIface.Items.Contains(selected)) cmbIface.SelectedItem = selected;
            else if (cmbIface.Items.Contains("all (3-0)")) cmbIface.SelectedItem = "all (3-0)";
            else if (cmbIface.Items.Count > 0) cmbIface.SelectedIndex = 0;

            state.Reset();
            stopping = false;
            CaptureArgs args = new CaptureArgs
            {
                Box = box, Sid = sid,
                First = cmbIface.SelectedItem != null ? cmbIface.SelectedItem.ToString() : (ifaces != null && ifaces.Length > 0 ? ifaces[0] : "all (3-0)"),
                All = ifaces
            };
            worker = new Thread(CaptureThread);
            worker.IsBackground = true;
            worker.Start(args);
            uiTimer.Start();
            btnStart.Enabled = true;
            btnStart.Text = "Live";
            btnStart.ForeColor = Color.White;
            blinkOn = true;
            btnStart.BackColor = Color.FromArgb(58, 148, 88);
            blinkTimer.Start();
            Status("Bitte warten — Mitschnitt startet …");
        }

        private void StartCaptureFailed(string message)
        {
            Log("Fehler: " + message);
            Status("Fehler: " + message);
            connecting = false;
            ResetStartButton();
            if (blockSeconds > 10 && blockSeconds < 600 && !autoRetried)
            {
                autoRetried = true;
                int warte = blockSeconds + 3;
                retryTimer.Interval = warte * 1000;
                retryTimer.Start();
                Log("Box gesperrt (" + blockSeconds + " s) — automatischer Versuch in " + warte + " s.");
                Status("Box gesperrt — automatischer Versuch in " + warte + " s");
            }
        }

        private bool streamEof;
        private void StopAllCaptures(string box, string sid)
        {
            try
            {
                HttpWebRequest stopReq = MakeRequest(box + "/cgi-bin/capture_notimeout?iface=stopall&capture=Stop&sid=" +
                                                     Uri.EscapeDataString(sid), sid, 5000);
                stopReq.ReadWriteTimeout = 5000;
                using (HttpWebResponse sr = (HttpWebResponse)stopReq.GetResponse())
                using (Stream ss = sr.GetResponseStream())
                {
                    byte[] b = new byte[512];
                    while (ss.Read(b, 0, b.Length) > 0) { }
                }
                Log("Alte Mitschnitte auf der Box gestoppt.");
            }
            catch (Exception ex) { Log("Stopp alter Mitschnitte: " + ex.Message); }
        }

        private void CaptureThread(object arg)
        {
            CaptureArgs a = (CaptureArgs)arg;
            StopAllCaptures(a.Box, a.Sid);
            List<string> candidates = new List<string>();
            candidates.Add(a.First);
            foreach (string i in a.All) if (!candidates.Contains(i)) candidates.Add(i);
            foreach (string iface in candidates)
            {
                if (stopping) return;
                string iv = IfaceValue(iface);
                // Exakt der Aufruf, den die Mitschnitt-Seite der Box selbst
                // benutzt (img src), nur ohne ".lua" am Endpunkt.
                string url = a.Box + "/cgi-bin/capture_notimeout?sid=" + Uri.EscapeDataString(a.Sid) +
                             "&capture=Start&snaplen=" + savedSnaplen + "&filter=" +
                             Uri.EscapeDataString(savedCaptureFilter) + "&ifaceorminor=" + Uri.EscapeDataString(iv);
                for (int attempt = 0; attempt < 3 && !stopping; attempt++)
                {
                  streamEof = false;
                  try
                  {
                    HttpWebRequest req = MakeRequest(url, a.Sid, 300000);
                    req.ReadWriteTimeout = 1800000;
                    captureReq = req;
                    Log("Versuche Schnittstelle " + iv + " (Versuch " + (attempt + 1) + ") …");
                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    using (Stream s = resp.GetResponseStream())
                    {
                        Log("Antwort " + iface + ": HTTP " + (int)resp.StatusCode + " (" + (resp.ContentType ?? "?") + ")");
                        bool ok = ReadCapture(s);
                        if (!ok)
                        {
                            Log("Kein pcap-Stream auf " + iface + " — nächste Schnittstelle.");
                            break;
                        }
                        if (streamEof)
                        {
                            Log("Stream-Ende auf " + iv + " — starte erneut (" + (attempt + 1) + "/3)");
                            StopAllCaptures(a.Box, a.Sid);
                            Thread.Sleep(700);
                            continue;
                        }
                        if (stopping) return;
                        Log("Mitschnitt läuft auf " + iface + ".");
                        BeginInvoke(new Action(delegate
                        {
                            Status("Bitte warten — warte auf erste Daten …");
                        }));
                        return;
                    }
                  }
                  catch (Exception ex)
                  {
                    if (stopping) return;
                    string detail = ex.Message;
                    WebException we = ex as WebException;
                    if (we != null && we.Response != null)
                    {
                        try
                        {
                            HttpWebResponse wr = (HttpWebResponse)we.Response;
                            using (StreamReader sr = new StreamReader(wr.GetResponseStream()))
                            {
                                string body = sr.ReadToEnd().Replace("\r", " ").Replace("\n", " ");
                                detail = "HTTP " + (int)wr.StatusCode + " — " + body.Substring(0, Math.Min(160, body.Length));
                            }
                        }
                        catch { }
                    }
                    Log(iface + ": " + detail);
                    break;
                  }
                }
            }
            Log("Keine Schnittstelle lieferte einen Mitschnitt. Details im Log.");
            try { BeginInvoke(new Action(delegate { Status("Kein Mitschnitt möglich — Log prüfen"); })); } catch { }
        }

        private bool ReadCapture(Stream s)
        {
            byte[] gh = new byte[24];
            if (!Tools.ReadExactly(s, gh, 0, 24)) return false;
            uint magic = Tools.BigEndian32(gh, 0);
            if (!(magic == 0xa1b2c3d4 || magic == 0xd4c3b2a1 || magic == 0xa1b23c4d ||
                  magic == 0x4d3cb2a1 || magic == 0x34cdb2a1 || magic == 0xa1b2cd34))
            {
                Log("Unerwartetes Stream-Format: " + Tools.Hex(gh));
                return false;
            }
            bool little = magic == 0xd4c3b2a1 || magic == 0x4d3cb2a1 || magic == 0x34cdb2a1;
            bool nano = magic == 0xa1b23c4d || magic == 0x4d3cb2a1 || magic == 0x34cdb2a1 || magic == 0xa1b2cd34;
            uint linkType = Tools.U32(gh, 20, little);
            state.LinkType = (int)linkType;
            Log("pcap-Stream: Link-Type " + linkType + (nano ? ", Nanosekunden" : ""));
            byte[] rh = new byte[16];
            long packets = 0;
            while (!stopping)
            {
                if (!Tools.ReadExactly(s, rh, 0, 16))
                {
                    if (!stopping) { Log("Stream-Ende: keine weiteren Pakete (" + packets + " gelesen)"); streamEof = true; }
                    return true;
                }
                uint tsSec = Tools.U32(rh, 0, little);
                uint tsFrac = Tools.U32(rh, 4, little);
                uint incl = Tools.U32(rh, 8, little);
                uint origLen = Tools.U32(rh, 12, little);
                if (incl == 0 || incl > 1048576)
                {
                    Log("Ungueltige Record-Laenge " + incl + " — Stream-Ende");
                    streamEof = true;
                    return true;
                }
                byte[] data = new byte[incl];
                if (!Tools.ReadExactly(s, data, 0, (int)incl))
                {
                    Log("Stream-Ende mitten im Paket");
                    streamEof = true;
                    return true;
                }
                packets++;
                if (packets == 1)
                {
                    Log("Erste Pakete verarbeitet.");
                    try
                    {
                        BeginInvoke(new Action(delegate
                        {
                            connecting = false;
                            Status(upnpUnavailable
                                ? "Live — Daten werden empfangen · Hinweis: UPnP nicht erreichbar, MACs per ARP"
                                : "Live — Daten werden empfangen");
                            if (upnpUnavailable)
                                Log("Hinweis: UPnP-Dienst nicht erreichbar - Hersteller werden lokal per ARP/OUI ermittelt.");
                        }));
                    }
                    catch { }
                }
                double ts = tsSec + (nano ? tsFrac / 1000000000.0 : tsFrac / 1000000.0);
                state.Add(ts, data, (int)origLen);
                // AVM haengt an jedes Paket 8 Zusatz-Byte an, die nicht in
                // incl_len gezaehlt werden -> vor dem naechsten Record-Header
                // ueberspringen, sonst liest man den Timestamp als Laenge.
                byte[] extra = new byte[8];
                if (!Tools.ReadExactly(s, extra, 0, 8)) { streamEof = true; return true; }
            }
            return true;
        }

        private void StopCapture()
        {
            connecting = false;
            stopping = true;
            HttpWebRequest req = captureReq;
            if (req != null) { try { req.Abort(); } catch { } }
            if (!string.IsNullOrEmpty(currentSid))
            {
                string box = txtBox.Text.Trim().TrimEnd('/');
                string sid = currentSid;
                Thread stop = new Thread(new ThreadStart(delegate
                {
                    try
                    {
                        HttpWebRequest sr = MakeRequest(box + "/cgi-bin/capture_notimeout?iface=stopall&capture=Stop&sid=" +
                                                       Uri.EscapeDataString(sid), sid, 5000);
                        using (HttpWebResponse rr = (HttpWebResponse)sr.GetResponse()) { rr.Close(); }
                    }
                    catch { }
                }));
                stop.IsBackground = true;
                stop.Start();
            }
            if (worker != null) { try { worker.Join(1500); } catch { } worker = null; }
            uiTimer.Stop();
            ResetStartButton();
            Status("Gestoppt.");
        }

        private void ResetStartButton()
        {
            btnStart.Enabled = true;
            btnStart.Text = "Start";
            btnStart.BackColor = Theme.Btn;
            btnStart.ForeColor = Theme.TextColor;
            blinkTimer.Stop();
        }

        private static string ExtractIp(string text)
        {
            if (string.IsNullOrEmpty(text)) return null;
            int i = text.LastIndexOf('(');
            if (i >= 0 && text.EndsWith(")")) return text.Substring(i + 1, text.Length - i - 2);
            text = text.Trim();
            // Geraet ohne Namen: LabelOf liefert nur die nackte IP
            if (Regex.IsMatch(text, @"^\d{1,3}(\.\d{1,3}){3}$")) return text;
            return null;
        }

        // Hostname aus der Box-Geraeteliste (TR-064), falls DNS/mDNS noch nichts liefern
        private string BoxNameOf(string ip)
        {
            if (string.IsNullOrEmpty(ip)) return null;
            foreach (string[] r in tr064Rows)
            {
                if (r[0] != "GERAETELISTE") continue;
                if (FindIpInText(r[2]) == ip) return r[1];
            }
            return null;
        }

        private void CheckNewDevices(List<Flow> flows)
        {
            int added = 0;
            foreach (Flow f in flows)
            {
                foreach (string ip in new string[] { f.Src, f.Dst })
                {
                    if (!Tools.IsPrivate(ip) || knownDevices.Contains(ip)) continue;
                    knownDevices.Add(ip);
                    SaveDevices();
                    if (added < 3 && !firstDeviceCheck)
                    {
                        string n = ownIps.Contains(ip) ? Environment.MachineName :
                                   (state.NameOf(ip) ?? state.DnsNameOf(ip) ?? BoxNameOf(ip));
                        string vend = vendorEnabled ? VendorOf(ip) : null;
                        string shown = (n != null ? n + " (" + ip + ")" : ip) +
                                       (string.IsNullOrEmpty(vend) ? "" : " · " + vend);
                        string msg = Lang.T("Neues Gerät im Netz: ", "New device on network: ") + shown;
                        Log(msg);
                        if (notifyEnabled) ShowIssueBalloon("Hinweis", msg);
                    }
                    added++;
                }
            }
            firstDeviceCheck = false;
        }

        // MAC-Wechsel melden (typisch fuer Zufalls-MAC im Privatsphaere-Modus)
        private void CheckMacChanges()
        {
            foreach (string[] kv in state.MacPairs())
            {
                string prev;
                if (seenMac.TryGetValue(kv[0], out prev) && prev != kv[1])
                    AddIssue("Hinweis", "MAC-Wechsel bei " + kv[0] + ": " + prev + " → " + kv[1] +
                        (Tools.IsRandomMac(kv[1]) ? " (Zufalls-MAC, Privatsphäre-Modus?)" : ""));
                seenMac[kv[0]] = kv[1];
            }
        }

        public Dictionary<int, long> DeviceSlots(string ip)
        {
            return state.DeviceSlots(ip);
        }

        public void ForgetProfile(ProfileForm f)
        {
            if (profileForm == f) profileForm = null;
        }

        private void ShowProfile(string ip)
        {
            if (profileForm == null || profileForm.IsDisposed)
                profileForm = new ProfileForm(this, ip);
            else
            {
                profileForm.Ip = ip;
                profileForm.RefreshData();
            }
            profileForm.Text = LabelOf(ip);
            if (!wlanCache.ContainsKey(ip) && DateTime.Now.Subtract(lastWlanFetch).TotalSeconds > 30)
            {
                lastWlanFetch = DateTime.Now;
                Thread wt = new Thread(new ThreadStart(delegate { LoadWlanInfo(ip); }));
                wt.IsBackground = true;
                wt.Start();
            }
            if (!profileForm.Visible) profileForm.Show();   // ohne Owner: darf auch hinter das Hauptfenster
            if (profileForm.WindowState == FormWindowState.Minimized) profileForm.WindowState = FormWindowState.Normal;
            profileForm.Activate();
        }

        // Fakten und Top-Ziele eines Geraets - alles aus dem laufenden Mitschnitt, nichts online
        public string CollectProfile(string ip, out List<string[]> rows)
        {
            rows = new List<string[]>();
            if (ip == null)
                return "Kein Gerät ausgewählt.\n\nDoppelklick auf ein Gerät in den Verbindungen\noder in Pro Gerät öffnet sein Profil.";
            long pk = 0, by = 0;
            double first = 0, last = 0;
            Dictionary<string, long[]> targets = new Dictionary<string, long[]>();
            Dictionary<string, double> targetLast = new Dictionary<string, double>();
            Dictionary<string, string> targetInfo = new Dictionary<string, string>();
            Dictionary<string, long> cats = new Dictionary<string, long>();
            HashSet<string> services = new HashSet<string>();
            HashSet<string> dnsServers = new HashSet<string>();
            foreach (Flow f in state.SnapshotAll())
            {
                bool up = f.Src == ip;
                bool down = f.Dst == ip;
                if (!up && !down) continue;
                string target = up ? f.Dst : f.Src;
                int rport = up ? f.Dport : f.Sport;
                string tk = target + "|" + rport + "|" + f.Proto;
                long[] agg;
                if (!targets.TryGetValue(tk, out agg)) { agg = new long[3]; targets[tk] = agg; }
                if (up) agg[0] += f.Bytes;
                if (down) agg[1] += f.Bytes;
                agg[2] += f.Packets;
                double ttlLast;
                if (!targetLast.TryGetValue(tk, out ttlLast) || f.Last > ttlLast) targetLast[tk] = f.Last;
                if (f.Info != null && !targetInfo.ContainsKey(tk)) targetInfo[tk] = f.Info;
                if (!up) continue;
                pk += f.Packets;
                by += f.Bytes;
                if (f.First > 0 && (first == 0 || f.First < first)) first = f.First;
                if (f.Last > last) last = f.Last;
                if (f.Info != null)
                {
                    string cat = Tools.Category(f.Info);
                    if (cat != null) { long cv; cats.TryGetValue(cat, out cv); cats[cat] = cv + f.Bytes; }
                    string pn2 = Tools.ProtoName(f.Proto, 0, f.Dport);
                    if ((pn2 == "mDNS" || pn2 == "SSDP") && services.Count < 6) services.Add(f.Info);
                }
                if (f.Proto == 17 && f.Dport == 53) dnsServers.Add(f.Dst);
            }
            double now = (DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
            StringBuilder s = new StringBuilder();
            string name = state.NameOf(ip) ?? state.DnsNameOf(ip);
            string unknown = Lang.T("unbekannt", "unknown");
            s.Append(Lang.T("Gerät:", "Device:")).Append("     ").Append(name ?? ip).Append('\n');
            if (name != null) s.Append(Lang.T("Adresse:", "Address:")).Append("   ").Append(ip).Append('\n');
            string mac = state.MacOf(ip);
            s.Append("MAC:       ").Append(mac ?? unknown);
            if (Tools.IsRandomMac(mac)) s.Append(Lang.T("  (Zufalls-MAC / Privatsphäre-Modus)", "  (random MAC / privacy mode)"));
            s.Append('\n');
            s.Append(Lang.T("Hersteller:", "Vendor:")).Append(" ").Append(vendorEnabled ? (VendorOf(ip) ?? unknown) : unknown).Append('\n');
            s.Append("System:    ").Append(Tools.OsGuess(state.FactsOf(ip)) ?? Lang.T("noch keine Hinweise (DHCP/mDNS/TTL)", "no hints yet (DHCP/mDNS/TTL)")).Append('\n');
            string status = last == 0 ? Lang.T("keine Daten", "no data") :
                (now - last < 8 ? Lang.T("aktiv", "active") : (now - last < 180 ? Lang.T("Leerlauf", "idle") : Lang.T("inaktiv", "inactive")));
            s.Append(Lang.T("Status:", "Status:")).Append("    ").Append(status);
            if (last > 0) s.Append("   ").Append(Lang.T("zuletzt", "last")).Append(" ").Append(Tools.TimeText(last));
            s.Append('\n');
            if (first > 0)
                s.Append(Lang.T("Kontakt:", "Contact:")).Append("   ").Append(Tools.TimeText(first)).Append(" ").Append(Lang.T("bis", "to")).Append(" ").Append(Tools.TimeText(last))
                 .Append(Lang.T(" (seit Mitschnitt-Beginn)", " (since capture start)")).Append('\n');
            s.Append(Lang.T("Verkehr:", "Traffic:")).Append("   ").Append(pk.ToString("N0", De)).Append(" ").Append(Lang.T("Pakete", "packets")).Append(", ").Append(Tools.FmtBytes(by)).Append('\n');
            if (profileLastIp == ip && profileLastTicks > 0)
            {
                double dt = now - profileLastTicks;
                if (dt > 0.2 && by >= profileLastBytes)
                    s.Append(Lang.T("Aktuell:", "Current:")).Append("   ").Append(Tools.FmtBytes((long)((by - profileLastBytes) / dt))).Append("/s\n");
            }
            profileLastIp = ip;
            profileLastBytes = by;
            profileLastTicks = now;
            if (cats.Count > 0)
            {
                List<KeyValuePair<string, long>> cl = cats.OrderByDescending(k => k.Value).Take(4).ToList();
                s.Append(Lang.T("Inhalte:", "Content:")).Append("   ");
                for (int i = 0; i < cl.Count; i++)
                {
                    s.Append(cl[i].Key).Append(' ')
                     .Append(Math.Round(cl[i].Value * 100.0 / Math.Max(1, by))).Append('%');
                    if (i < cl.Count - 1) s.Append(" · ");
                }
                s.Append('\n');
            }
            if (services.Count > 0) s.Append(Lang.T("Dienste:", "Services:")).Append("   ").Append(string.Join(" · ", services.Take(4))).Append('\n');
            if (dnsServers.Count > 0) s.Append(Lang.T("DNS-Server:", "DNS servers:")).Append(" ").Append(string.Join(", ", dnsServers.OrderBy(x => x).Take(4))).Append('\n');
            if (state.DnsCount > 0) s.Append("DNS-Cache: ").Append(state.DnsCount).Append(" ").Append(Lang.T("Namen aus Antworten", "names from answers")).Append('\n');
            DevFacts df = state.FactsOf(ip);
            if (df != null)
            {
                if (df.Agents.Count > 0)
                    s.Append("HTTP-Agent: ").Append(string.Join(" · ", df.Agents.OrderByDescending(k => k.Value).Take(3).Select(k => k.Key))).Append('\n');
                if (!string.IsNullOrEmpty(df.HttpServer))
                    s.Append("HTTP-Server: ").Append(df.HttpServer).Append('\n');
                if (df.Codes.Count > 0)
                    s.Append("HTTP-Status: ").Append(string.Join(", ", df.Codes.OrderByDescending(k => k.Value)
                        .Select(k => k.Key + " (" + k.Value + ")").Take(5))).Append('\n');
                if (df.TcpSyn > 0)
                {
                    int noAck = 0;
                    foreach (Flow ff in state.SnapshotAll()) if (ff.Src == ip && ff.SynSent && !ff.SynAckSeen) noAck++;
                    s.Append("TCP: ").Append(df.TcpSyn).Append(" SYN · ").Append(df.TcpSynAck).Append(" SYN-ACK · ")
                     .Append(df.TcpRst).Append(" RST · ").Append(df.TcpSynRetrans).Append(Lang.T(" SYN erneut", " SYN retries"))
                     .Append(noAck > 0 ? " · " + noAck + Lang.T(" ohne Antwort", " without reply") : "").Append('\n');
                }
                if (df.Ja3 != null)
                    s.Append("TLS JA3: ").Append(df.Ja3.Substring(0, 12)).Append("…").Append(df.TlsInfo != null ? " · " + df.TlsInfo : "").Append('\n');
                if (df.DhcpParsed)
                {
                    s.Append("DHCP: ");
                    if (df.Lease > 0) s.Append("Lease ").Append(Math.Round(df.Lease / 3600.0, 1)).Append(" h · ");
                    if (df.Router != null) s.Append("Router ").Append(df.Router).Append(" · ");
                    if (df.DhcpDns != null) s.Append("DNS ").Append(df.DhcpDns).Append(" · ");
                    if (df.Domain != null) s.Append(Lang.T("Domäne", "Domain")).Append(" ").Append(df.Domain).Append(" · ");
                    if (df.ClientId != null) s.Append("Client-ID ").Append(df.ClientId).Append(" · ");
                    s.Append("IP ").Append(ip).Append('\n');
                }
                if (df.BcastPkts + df.McastPkts > 0)
                    s.Append(Lang.T("Rauschen:", "Noise:")).Append(" ").Append(df.BcastPkts).Append(" Broadcast (").Append(Tools.FmtBytes(df.BcastBytes))
                     .Append(") · ").Append(df.McastPkts).Append(" Multicast (").Append(Tools.FmtBytes(df.McastBytes))
                     .Append(")");
                if (df.MdnsPkts > 0 || df.SsdpPkts > 0)
                    s.Append("  · mDNS ").Append(df.MdnsPkts).Append(" · SSDP ").Append(df.SsdpPkts);
                s.Append('\n');
            }

            // Alle Ziele - mit aufgeloestem Namen/Domain, Up/Down und Land
            List<KeyValuePair<string, long[]>> tl = targets.OrderByDescending(k => k.Value[0] + k.Value[1]).ToList();
            foreach (KeyValuePair<string, long[]> kv in tl)
            {
                string[] parts = kv.Key.Split('|');
                int rport, proto;
                int.TryParse(parts[1], out rport);
                int.TryParse(parts[2], out proto);
                string info;
                targetInfo.TryGetValue(kv.Key, out info);
                string cat = info != null ? Tools.Category(info) : null;
                string code;
                string land = Tools.IsPrivate(parts[0]) ? "LAN" :
                    (geoCache.TryGetValue(parts[0], out code) && !string.IsNullOrEmpty(code) ? code : "–");
                string nametext = state.NameOf(parts[0]) ?? state.DnsNameOf(parts[0]);
                string lbl = (cat != null ? "[" + cat + "] " : "") +
                             (info != null ? info + "  " : "") + LabelOf(parts[0]);
                double lastT; targetLast.TryGetValue(kv.Key, out lastT);
                rows.Add(new string[] {
                    lbl + ":" + rport,
                    parts[0],
                    cat ?? "",
                    Tools.ProtoName(proto, 0, rport),
                    Tools.FmtBytes(kv.Value[0]),
                    Tools.FmtBytes(kv.Value[1]),
                    kv.Value[2].ToString("N0", De),
                    land,
                    lastT > 0 ? Tools.TimeText(lastT) : "-",
                    (nametext == null && info == null) ? "0" : "1" });
            }
            string wlan;
            if (wlanCache.TryGetValue(ip, out wlan)) s.Append(wlan).Append('\n');
            return s.ToString();
        }

        private void QueueGeo(List<Flow> flows)
        {
            // Alle Ziele berücksichtigen (auch seltene, die nicht in der sichtbaren Liste stehen)
            if (DateTime.Now.Subtract(lastGeoRequest).TotalMilliseconds < 2000) return;
            if (Interlocked.CompareExchange(ref geoInFlight, 0, 0) >= 2) return;   // keine Anhaufung bei langsamen Antworten
            string pick = null;
            foreach (Flow f in flows)
            {
                if (Tools.IsPrivate(f.Dst) || geoCache.ContainsKey(f.Dst)) continue;
                DateTime failed;
                // Fehlgeschlagene IPs nach 90 s erneut versuchen (Rate-Limit des Dienstes)
                if (geoPending.TryGetValue(f.Dst, out failed) && DateTime.Now.Subtract(failed).TotalSeconds < 90) continue;
                pick = f.Dst; break;
            }
            if (pick == null) return;
            lastGeoRequest = DateTime.Now;
            string ip = pick;
            Interlocked.Increment(ref geoInFlight);
            Thread t = new Thread(new ThreadStart(delegate
            {
                try { GeoLookup(ip); }
                finally { Interlocked.Decrement(ref geoInFlight); }
            }));
            t.IsBackground = true;
            t.Start();
        }

        // MAC ueber ARP aus dem lokalen Netz aueloesen (kein Box-Endpunkt noetig)
        private void QueueArp(List<Flow> flows)
        {
            if (!vendorEnabled) return;
            if (DateTime.Now.Subtract(lastArpTry).TotalMilliseconds < 400) return;
            string pick = null;
            foreach (Flow f in flows)
            {
                if (!Tools.IsPrivate(f.Src)) continue;
                if (state.MacOf(f.Src) != null) continue;
                DateTime tried;
                if (arpTried.TryGetValue(f.Src, out tried) && DateTime.Now.Subtract(tried).TotalSeconds < 120) continue;
                pick = f.Src; break;
            }
            if (pick == null) return;
            lastArpTry = DateTime.Now;
            string ip = pick;
            Thread t = new Thread(new ThreadStart(delegate
            {
                try
                {
                    byte[] mac = new byte[6];
                    int len = 6;
                    int dest = BitConverter.ToInt32(IPAddress.Parse(ip).GetAddressBytes(), 0);
                    if (SendARP(dest, 0, mac, ref len) == 0 && len >= 6)
                    {
                        string value = BitConverter.ToString(mac, 0, 6).Replace("-", ":");
                        state.SetMac(ip, value);
                        SaveMacs();
                        string vend = Tools.Vendor(value);
                        if (vend != null) Log("Hersteller " + ip + ": " + vend + " (" + value + ")");
                    }
                }
                catch { }
                try { BeginInvoke(new Action(delegate { arpTried[ip] = DateTime.Now; })); } catch { }
            }));
            t.IsBackground = true;
            t.Start();
        }

        // Fehlende Gerätenamen per DNS/NetBIOS auflösen (nur lokale IPs, gedrosselt)
        private void QueueDns(List<Flow> flows)
        {
            if (DateTime.Now.Subtract(lastDnsTry).TotalMilliseconds < 500) return;
            string pick = null;
            foreach (Flow f in flows)
            {
                if (!Tools.IsPrivate(f.Src) || state.NameOf(f.Src) != null) continue;
                DateTime tried;
                // Fehlgeschlagene DNS-Lookups nach 2 Minuten erneut versuchen
                if (dnsTried.TryGetValue(f.Src, out tried) && DateTime.Now.Subtract(tried).TotalSeconds < 120) continue;
                pick = f.Src; break;
            }
            if (pick == null) return;
            lastDnsTry = DateTime.Now;
            string ip = pick;
            Thread t = new Thread(new ThreadStart(delegate
            {
                try
                {
                    IPHostEntry he = Dns.GetHostEntry(ip);
                    if (he != null && !string.IsNullOrEmpty(he.HostName))
                    {
                        string hn = he.HostName.Split('.')[0];
                        if (hn.Length > 0) { state.AddName(ip, hn); SaveNames(); }
                    }
                }
                catch { }
                try { BeginInvoke(new Action(delegate { dnsTried[ip] = DateTime.Now; })); } catch { }
            }));
            t.IsBackground = true;
            t.Start();
        }

        private void GeoLookup(string ip)
        {
            string code = null;
            Exception lastError = null;
            // RIPEstat (RIPE NCC, NL) - HTTPS, kein Key, kein Tageslimit.
            // Zeitueberschreitungen sind sporadisch: 12 s Zeitlimit + ein stiller zweiter Versuch.
            for (int attempt = 0; attempt < 2; attempt++)
            {
                try
                {
                    HttpWebRequest r = (HttpWebRequest)WebRequest.Create(
                        "https://stat.ripe.net/data/geoloc/data.json?resource=" + Uri.EscapeDataString(ip));
                    r.Timeout = 12000; r.ReadWriteTimeout = 12000; r.Proxy = null;
                    using (HttpWebResponse resp = (HttpWebResponse)r.GetResponse())
                    using (StreamReader sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                    {
                        string json = sr.ReadToEnd();
                        Match m = Regex.Match(json, "\"country\":\"([A-Z]{2})\"");
                        code = m.Success ? m.Groups[1].Value : "";
                    }
                    break;   // Antwort da (auch "kein Land") -> kein Retry noetig
                }
                catch (Exception ex)
                {
                    lastError = ex;
                    if (attempt == 0) Thread.Sleep(800);
                }
            }
            if (string.IsNullOrEmpty(code))
            {
                Log("Geo-Abfrage " + ip + ": " + (lastError != null ? lastError.Message : "keine Antwort"));
                code = "";   // Fehler nur im Speicher merken, nicht dauerhaft cachen
            }
            // Alle Aenderungen an geoCache auf dem UI-Thread (FillFlowGrid liest parallel)
            try
            {
                BeginInvoke(new Action(delegate
                {
                    if (string.IsNullOrEmpty(code))
                    {
                        // Rate-Limit/Netzfehler: nicht dauerhaft sperren, nach 90 s erneut versuchen
                        geoPending[ip] = DateTime.Now;
                    }
                    else
                    {
                        geoCache[ip] = code;
                        geoPending.Remove(ip);
                        try { File.AppendAllText(geoCachePath, ip + "=" + code + Environment.NewLine); } catch { }
                    }
                    FillFlowGrid(state.Snapshot());
                }));
            }
            catch { }
        }

        private void ShowHelp()
        {
            string[] titles = Lang.English
                ? new string[] { "Info", "Quick start", "Interface", "Interfaces", "Usage", "Settings & files", "Issues", "Privacy" }
                : new string[] { "Info", "Schnellstart", "Oberfläche", "Schnittstellen", "Bedienung", "Einstellungen & Dateien", "Probleme", "Datenschutz" };
            string[] textsDe = {
@"FBLM  ·  Version {VERSION}

Live-Mitschnitt der FRITZBox: wer verbindet sich wohin?

Entwickelt von FrankPA mit KI · MIT-Lizenz, Namensnennung erwünscht.

Funktion: Box-Mitschnitt /cgi-bin/capture_notimeout, Namen aus data.lua, Login ueber login_sid.lua (PBKDF2 v2). Hersteller lokal per ARP/OUI.
Voraussetzungen: FRITZBox mit neuerem FRITZOS, Box-Passwort, PC im Heimnetz - kein Proxy, kein Root. Einschränkungen: Register Probleme.

• Alles bleibt lokal · Passwort nie gespeichert · GeoIP optional · Payload standardmäßig aus
• Geräteanalyse passiv: Hersteller, System, Zufalls-MAC, Profil per Doppelklick

Start: Enter im Passwortfeld oder Start-Knopf.",

@"FB-Live-Monitor zeigt live, welcher Client im Heimnetz mit welchem Ziel verbindet.

1. Box-Adresse prüfen - Standard: http://fritzbox.local
2. Passwort eintippen und ENTER drücken (oder auf Start klicken)
3. Button wechselt zu Live und blinkt grün: Mitschnitt läuft
4. Erneuter Klick stoppt den Mitschnitt

Das Passwort wird nie gespeichert und landet in keiner Datei.",

@"OBEN
FRITZBox = Adresse der Box. Benutzer wird von der Box übernommen.
Passwort = Box-Passwort. Schnittstelle = Mitschnitt-Quelle (Standard: all).
Start / Live = Mitschnitt starten und stoppen. Info = diese Anleitung mit Version, Bedienung und Datenschutz.
Helles Design = Design wechseln. GeoIP = Länder zu öffentlichen Zielen. Hersteller werden immer automatisch aus MAC und Gerätename ermittelt.

KENNZAHLEN
Pakete = gezählte Pakete. Volumen = Datenmenge. Aktuell = Rate pro Sekunde.
Verbindungen = unterschiedliche Verbindungen. Geräte (lokal) = Clients im Netz.
↑ Upload / ↓ Download = Datenrate von und zum Heimnetz nach außen.
Im Fenstertitel stehen außerdem die öffentliche IP und die beiden Raten.

CHARTS
Traffic über Zeit = Datenmenge der letzten zwei Minuten in 2-Sekunden-Fenstern, als Fläche gezeichnet.
Protokolle = farbiger Anteilsbalken und die prozentuale Verteilung aller Protokolle.

FARBEN
TLS rot = verschlüsseltes Web
TCP blau = direkte Verbindungen
UDP grün = einzelne Datagramme
DNS violett = Namensauflösung
HTTP gelb = unverschlüsseltes Web
NTP cyan = Zeitserver
ICMP orange = Ping und Diagnose
ICMPv6 orange = IPv6-Diagnose
DoT / DoH violett = verschlüsseltes DNS (Port 853 bzw. bekannte DoH-Anbieter)
mDNS türkis = lokale Dienste (z. B. AirPlay, Google Cast)
SSDP bernstein = UPnP-Geraetebeschreibungen
Sonstiges grau
Die Farben gelten für die Protokoll-Spalte, den Anteilsbalken und die Prozent-Verteilung.",

@"SCHNITTSTELLEN

Die Liste wird nach dem Login live von der Box gelesen und für dieses Boxmodell in der settings.txt gespeichert (Zeilen ifaces_...). Beim nächsten Start stehen die zuletzt gefundenen Schnittstellen schon vor dem Login bereit; die letzte Auswahl (iface=...) ist dein Favorit.

all (auch all (3-0)) = ALLES zusammen: LAN-Buchsen, WLAN und internes Routing. Empfohlen, wenn du sehen willst, welcher Client wohin verbindet.
lan0 = nur die physischen LAN-Buchsen; WLAN-Clients fehlen hier.
wlan / avm-wg = WLAN bzw. internes AVM-WLAN-Management.
guest / guest* = Gäste-WLAN, vom Heimnetz getrennt.
internet = WAN-Seite nach NAT: du siehst Ziele, aber nicht den internen Client.
eth*, nsgmii, nrgmii, ngmii, erouter0, lbr0, wg0, erspan0, adp0.* = interne Ports, Bridges oder Diagnose-Taps der Box - für die normale Analyse meist uninteressant.

Namen und Nummern hängen von Modell und Firmware ab; die Auswahl zeigt nur, was die Box wirklich anbietet. Tipp: mit all starten.",

@"VERBINDUNGSTABELLE
Von (Gerät) = lokaler Client mit Name, falls bekannt.
Nach = Ziel mit Domain aus DNS/SNI und Kategorie in eckigen Klammern.
Protokoll / Pakete / Volumen / Zuletzt / Land (Flagge) = Details.
Erkennbare Dienste: DNS (mit DNS-Server), DoT (DNS over TLS, Port 853), DoH (DNS over HTTPS an dns.google/cloudflare-dns.com), mDNS (Dienste wie _airplay._tcp.local) und SSDP (UPnP-Geraetebeschreibungen).
Unter dem Verbindungs-Fenster stehen der Protokoll-Balken, die Prozent-Verteilung und die Zeile DNS-Server im Einsatz (alle aktuell genutzten DNS-Server, bis zu vier angezeigt).

• Klick auf ein Gerät filtert die Tabelle auf diesen Client. Klick auf dasselbe Gerät oder auf den Button Filter: alle hebt den Filter auf. Doppelklick öffnet das Geräteprofil. Oben stehen Start und Info, darunter Analysen und FB; die fünf Optionen liegen in zwei Zeilen daneben. Ein Klick auf FB öffnet das maximierte Fenster mit FB-Ereignissen, TR-064 und einem Mitschnitt-Button, der die Mitschnittseite im Browser aufruft.
• Das Suchfeld über der Tabelle durchsucht alle Verbindungen nach Name, Domain, IP oder Protokoll.
• Klick auf einen Spaltenkopf sortiert; ein Pfeil zeigt die Richtung, nochmal klicken kehrt sie um. Sortierung und Scrollposition bleiben beim Aktualisieren erhalten.
• HTML-Export speichert die Verbindungen und die Prozent-Verteilung als HTML-Datei im Rechner-Unterordner (nur lokal).
• Namen und Hersteller kommen automatisch aus der Box, aus DHCP-Hostnamen, aus DNS-Antworten (IP → Domain) oder aus der lokal gespeicherten Zuordnung — eine manuelle Eingabe ist nicht nötig.
• Schalter Payload (standardmäßig aus): zeigt im Analysen-Fenster das Register Payload mit Klartext von DNS, HTTP, MQTT und NTP. Zu jedem Eintrag stehen Art, Details (z. B. Query-Typ und Antwort-IPs bei DNS, Methode/Status/Server bei HTTP, MQTT-Topic, NTP-Version), Warnungen (NXDOMAIN, DNS-Tunnel-Verdacht, Basic-Auth oder Zugangsdaten im Klartext, WebSocket) und die Anzahl entfernter sensibler Felder; die Detailansicht zeigt zusätzlich Host, User-Agent, Status, Content-Type, MQTT-Topic bzw. DNS-Frage und Antworten. Das Suchfeld filtert nach Gerät, Ziel, Art oder Stichwort; der Payload-Export speichert alles redigiert als HTML-Datei im Rechner-Unterordner. Cookies, Tokens und Passwörter werden automatisch entfernt; es wird nichts geloggt. TLS-Inhalte bleiben verschlüsselt und werden nicht angezeigt.

UNTEN LINKS
Pro Gerät = jedes Gerät mit Hersteller und Paketanzahl. Spaltenbreiten können mit der Maus angepasst werden; der System-Hinweis steht im Geräteprofil. «Zufalls-MAC» kennzeichnet Geräte im Privatsphäre-Modus. Doppelklick öffnet das Geräteprofil. Log = Ereignisse und Fehler.
GERÄTEPROFIL (Doppelklick auf ein Gerät in Verbindungen oder Pro Gerät)
Zeigt live: Name, IP, MAC, Hersteller, vermutetes System, Status (aktiv/Leerlauf/inaktiv), erster und letzter Kontakt, Pakete, Volumen, aktuelle Rate, Inhalte-Kategorien, erkannte Dienste (mDNS/SSDP) und genutzte DNS-Server. Zusätzlich: HTTP-User-Agent und Statuscodes, HTTP-Server-Header von Geräten im Netz, TCP-Kennzahlen (SYN/SYN-ACK/RST/SYN erneut/ohne Antwort), TLS-JA3-Fingerprint mit TLS-Version/ALPN/GREASE, DHCP-Lease mit Router/DNS/Domäne/Client-ID sowie Broadcast-/Multicast-Last (auch mDNS/SSDP-Pakete). Darunter stehen alle Ziele (nicht nur die größten) mit aufgelöstem Namen bzw. Domain, Ziel-IP, Kategorie, Protokoll, Upload, Download, Paketanzahl, Land (Flagge) und letztem Kontakt mit vollem Datum — sortierbar und per Spaltenzug breitenverstellbar. über der Zieltabelle zeigt ein kleines Chart den Aktivitätsverlauf des Geräts (2-Sekunden-Fenster); darunter stehen die Verbindungsziele mit Anzahl und Protokollfarben wie im Hauptfenster, dazu Suche und HTML-Export. Der Trenner zwischen oberem Faktenbereich und Zieltabelle ist verschiebbar; seine Position wird gespeichert. Rechtsklick auf ein Ziel öffnet ein Menü: die IP im Standardbrowser suchen (Standard: DuckDuckGo, Suchdienst in der INI unter [Search] einstellbar), `http://IP` öffnen oder die IP kopieren. Fensterposition und -größe werden gespeichert; das Profil folgt dem hellen/dunklen Design.
ZUSATZFENSTER (Buttons „Analysen“ und „FB“ unter Start/Info; Analysen auch per Klick auf eine Windows-Benachrichtigung): „Analysen“ zeigt Probleme und Payload, das maximierte „FB“-Fenster zeigt FB-Ereignisse, TR-064 und einen Mitschnitt-Button für den Browser. Position und Größe werden gespeichert; beide Zusatzfenster öffnen standardmäßig maximiert und folgen dem hellen/dunklen Design. Das Info-Fenster enthält unten einen anklickbaren Verweis auf https://github.com/FPAA/FB-Live-Monitor.
Probleme = gesammelte Fehler und Warnungen (neueste zuerst), farblich nach Schwere. Rechtsklick auf eine Meldung zeigt Details (Gerät, Fakten, passende Verbindungen, Log-Auszug), filtert das Gerät, öffnet sein Profil, springt ins Log oder kopiert die Meldung. Der Probleme-Export speichert alle Meldungen als HTML-Datei im Rechner-Unterordner; Einträge werden nicht automatisch gelöscht, das Suchfeld filtert nach Text, Art oder Uhrzeit. Auch auffällige Pakete werden gemeldet: ICMP nicht erreichbar/Redirect/Zeitüberschreitung sowie DNS-Fehler (z. B. NXDOMAIN). DoH-/DoT-Hinweise zeigen, wenn ein Gerät verschlüsseltes DNS an einen externen Anbieter richtet — je Gerät und Ziel nur einmal. Ein MAC-Wechsel bei derselben IP (etwa durch Zufalls-MAC) wird ebenfalls als Hinweis gemeldet. Weitere Hinweise: Portscan (viele Ports in 10 Sekunden), SYN ohne SYN-ACK, RST ohne Verbindung, HTTP-5xx-Fehler und ein zweiter DHCP-Server im Netz. Ist oben 'Melden' aktiviert, erscheint jedes neue Problem und jedes neue Gerät zusätzlich als Windows-Benachrichtigung neben der Uhr — auch bei minimiertem Fenster; ein Klick auf die Meldung öffnet das Analysen-Fenster mit der Register Probleme.
FB-Ereignisse = Meldungen aus dem Box-Log (Oberfläche #/log), gelesen über data.lua?page=log mit der bestehenden Sitzung, etwa einmal pro Minute aktualisiert — mit Suche und HTML-Export.
TR-064 wird beim Verbinden geladen und etwa einmal pro Minute aktualisiert. Die Geräteliste der Box steht als Tabelle mit den Spalten Name, IP, MAC, Profil, WAN, Anbindung WLAN/LAN, Band, Tempo und WLAN-Details (Anbindung und Datenrate direkt aus `X_AVM-DE_GetSpecificHostEntryByIP`, sofern die Box es meldet), dazu die Kindersicherungs-Sperren und alle gelesenen WLAN-Werte der einzelnen Funkmodule. Unter „Schalter“ stehen alle rein lesend ausgelesenen Einstellungen und Zustände der Box (Sicherheit, Fernzugriff, UPnP, MyFritz, DHCP, WAN, WLAN, Speicher, Telefonie, System) — ohne Passwörter und ohne jede Änderung; sie sind im TR-064-HTML-Export enthalten. Die Tabellenhöhe ist am Trenner verschiebbar, die Spaltenbreiten sind ziehbar (Zeilenhöhe bleibt fest); ein Klick auf eine Spaltenüberschrift sortiert, IP-Adressen numerisch (192.168.1.10 vor .11). Höhe, Breiten und Sortierung werden gespeichert. Im Geräteprofil stehen oben die Verbindungsziele mit Suche und HTML-Export.

TRAFFIC ÜBER ZEIT
Der Chart links oben zeigt den Datenverkehr der letzten zwei Minuten (2-Sekunden-Intervalle) als Fläche; unten stehen Start- und Endzeit, oben rechts die Spitze im Zeitfenster.",

@"Alle Dateien liegen portabel in einem Unterordner mit dem Namen des Rechners, auf dem das Programm läuft. Der ganze Programmordner kann verschoben werden.

settings.txt = Design, GeoIP, Payload- und Melden-Schalter, Box-Adresse, Benutzername, Fensterposition (auch die des Geräteprofils), Schnittstellen-Favorit und gefundene Schnittstellen je Boxmodell (ifaces_...).
FB-Live-Monitor.ini = Kategorien, Herstellerregeln, MAC-Präfixe und die Such-URL für den Browser-Rechtsklick (frei editierbar, beim Start geladen).
fb_devices.txt = Geraetedaten in einer Datei: [Names] IP=Name, [Macs] IP=MAC fuer die Herstelleranzeige, [Known] bekannte IPs als Basis fuer die Meldung Neues Geraet im Netz.
geo_cache.txt = Land zu öffentlicher IP, damit nicht alles neu abgefragt wird.
FBLM_monitor.log = Ereignisse, Fehler und Meldungen - keine Passwörter, keine Sitzungskennung, keine Verbindungsdaten.

Das Design wird beim Umschalten sofort gespeichert, die Fenstergröße beim Schließen.",

@"Kein Traffic? Schnittstelle all verwenden. lan0 sieht nur LAN-Buchsen; ist der PC per WLAN verbunden, fehlen die eigenen Pakete. internet zeigt Ziele, aber nicht den internen Client.

Box gesperrt? Zu viele Fehlversuche sperren die Box kurzzeitig. Die App wartet und versucht automatisch erneut - besser eine Pause einlegen.

Kein Gerätename? Die Box kennt das Gerät nicht unter dieser IP oder Reverse-DNS liefert nichts (bei IoT-Geräten und Handys üblich). Einfach Doppelklick auf das Gerät und einen Namen vergeben - der bleibt dauerhaft gespeichert.

Land fehlt? RIPEstat (RIPE NCC, Niederlande) liefert den Ländercode verschlüsselt per HTTPS. Die App fragt gedrosselt (höchstens zwei gleichzeitig), versucht Zeitüberschreitungen einmal sofort erneut und andere Fehler nach 90 Sekunden. Erfolge werden gecacht.

EINSCHRÄNKUNGEN - Boxmodell und Firmware
Der Mitschnitt nutzt den Endpunkt /cgi-bin/capture_notimeout und die Anmeldung ueber login_sid.lua?version=2 (PBKDF2). Beides bieten vor allem neuere FRITZOS-Versionen. Bei aelterer Firmware oder anderen Modellen koennen die Endpunkte fehlen oder anders heissen; die App probt mehrere Varianten und meldet im Register Probleme, wenn kein Stream zustande kommt. Standardmaessig werden pro Paket nur 64 Byte (nur Header: IP, Port, Flags) von der Box uebertragen (snaplen=64 in settings.txt); das haelt den Mitschnitt-Strom ueber WLAN moeglichst klein. Optional lassen sich in settings.txt eigene Filter setzen (capturefilter=not host <eigene-IP>, um den eigenen PC und den Mitschnitt-Rueckstrom auszusparen). Volle Pakete bzw. Payload-Analyse: snaplen=1600 bzw. 128. Volumen und Raten werden weiter aus der originaelen Paketlaenge berechnet. Bei WLAN-Verbindung des PCs ist trotzdem ein LAN-Kabel die sauberste Loesung, weil der Mitschnitt sonst denselben Halbduplex-Kanal wie der Upload belegt.
Die angebotenen Schnittstellen und ihre Nummern (etwa all (3-0), lan0, wlan, guest) haengen vom Modell und von der Firmware ab. Die Liste wird bei jedem Login neu gelesen; nicht vorhandene Interfaces koennen nicht ausgewaehlt werden.
Geraetelisten aus data.lua und UPnP sind nicht auf allen Modellen/Versionen gleich vollstaendig. Fehlen Namen oder MACs, weicht die App auf lokales ARP und die OUI-Tabelle aus. Gaeste-WLAN, Mesh-Repeater, Client-Isolation oder interne Bridges koennen einzelne Clients im Mitschnitt unsichtbar machen.
Hardware-Offloading und modellabhaengige Capture-Pfade koennen Verkehr auslassen; Broadcast, mDNS und SSDP werden nicht auf allen Firmware-Versionen an den Mitschnitt weitergegeben. Die Anzeige erhebt deshalb keinen Anspruch auf Vollstaendigkeit.
Payload, HTTP-User-Agent, JA3 und TLS-SNI setzen unverschluesselte Header/Handshakes voraus. Bei TLS 1.3, DoH/DoT und QUIC bleibt der Inhalt verschluesselt; bei verschluesseltem DNS fehlen auch die Antwortnamen fuer den DNS-Cache.",

@"Kein Proxy, kein Webserver, kein Browser: Die EXE verbindet sich direkt mit der FRITZBox.

Die eigene IP im Titel kommt ausschließlich lokal aus der Box (TR-064); bei CGNAT bleibt sie leer. An RIPEstat (EU, HTTPS) gehen nur öffentliche Ziel-IPs für die Länderflaggen. Kein Passwort, keine lokalen IPs, keine Gerätenamen, keine Domains, keine Ports.
Abschaltbar über die Checkbox GeoIP (online). Alle Daten und Auswertungen bleiben lokal im Programmordner.

Das Box-Passwort wird nie gespeichert oder geschrieben; die Sitzungskennung (SID) bleibt nur im Arbeitsspeicher. Das Protokoll (FBLM_monitor.log) enthält nur Ereignisse und Fehler - keine Passwörter, keine Sitzungskennung, keine Verbindungsdaten oder Gerätelisten. Payload-Inhalte landen ebenfalls nie in einer Datei.

Das vermutete System der Geräte entsteht ausschließlich passiv aus DHCP-Optionen, mDNS/SSDP-Text und dem TTL-Wert. Auch TCP-Flags, TLS-ClientHello (JA3), HTTP-Header, DHCP-Lease-Optionen und Broadcast-Zähler werden nur aus dem laufenden Mitschnitt gelesen. Es werden keine Geraete angepingt, aktiv gescannt oder Zusatzabfragen an die Box gestellt; Zufalls-MACs werden nur aus dem lokal verwalteten Bit der MAC-Adresse erkannt. DNS-Antworten (A/AAAA) werden im laufenden Mitschnitt als IP-zu-Domain-Zuordnung zwischengespeichert und für die Namensauflösung verwendet; diese Zuordnung wird nicht gespeichert. Das Rechtsklick-Menü im Geräteprofil öffnet ausschließlich auf deine ausdrückliche Aktion den Standardbrowser; ohne Klick verlässt nichts den PC."
            };
            string[] textsEn = {
@"FBLM  ·  Version {VERSION}

Live packet capture of the FRITZBox: which client connects where?

Developed by FrankPA with AI · MIT licence, attribution appreciated.

Function: box capture /cgi-bin/capture_notimeout, names from data.lua, login via login_sid.lua (PBKDF2 v2). Vendors locally via ARP/OUI.
Requirements: FRITZBox with recent FRITZOS, box password, PC in the same home network - no proxy, no root. Limitations: Issues tab.

• All local · password never stored · GeoIP optional · payload off by default
• Passive device analysis: vendor, system, random MAC, profile via double-click

Start: Enter in the password field or the Start button.",

@"FB-Live-Monitor shows live which client in your home network connects where.

1. Check the box address - default: http://fritzbox.local
2. Enter the password and press ENTER (or click Start)
3. The button changes to Live and blinks green: capture is running
4. Click again to stop

The password is never stored and never written to any file.",

@"TOP
FRITZBox = box address. The user name is taken from the box.
Password = box password. Interface = capture source (default: all).
Start / Live = start and stop capture. Info = this guide with version, usage and privacy.
Light = switch theme. GeoIP = countries for public destinations. Vendors are always determined locally from MAC and device name.

NUMBERS
Packets = counted packets. Volume = data volume. Current = rate per second.
Connections = distinct connections. Devices (local) = clients in the network.
↑ Upload / ↓ Download = data rate from and to the home network.
The window title also shows the detected device count and the public IP.

CHARTS
Traffic over time = data volume of the last two minutes in 2-second intervals, drawn as an area.
Protocols = coloured share bar and percentage distribution of all protocols.

COLOURS
TLS red = encrypted web; TCP blue = direct connections; UDP green = single datagrams; DNS violet = name resolution; HTTP yellow = unencrypted web; NTP cyan = time server; ICMP/ICMPv6 orange = ping and diagnostics.
DoT / DoH violet = encrypted DNS (port 853 / known DoH providers); mDNS teal = local services (AirPlay, Google Cast); SSDP amber = UPnP device descriptions; other grey.
Colours apply to the protocol column, the share bar and the percentage distribution.",

@"INTERFACES

The list is read live from the box after login and saved in settings.txt for this box model (ifaces_... lines). On the next start the last discovered interfaces are already available before login; the last choice (iface=...) is your favourite.

all (also all (3-0)) = EVERYTHING combined: LAN ports, Wi-Fi and internal routing. Recommended to see which client connects where.
lan0 = physical LAN ports only; Wi-Fi clients are missing here.
wlan / avm-wg = Wi-Fi / internal AVM Wi-Fi management.
guest / guest* = guest Wi-Fi, separated from the home network.
internet = WAN side after NAT: you see destinations but not the internal client.
eth*, nsgmii, nrgmii, ngmii, erouter0, lbr0, wg0, erspan0, adp0.* = internal ports, bridges or diagnostic taps of the box - usually not useful for normal analysis.

Names and numbers depend on model and firmware; the selection only shows what the box actually offers. Tip: start with all.",

@"CONNECTIONS TABLE
From (device) = local client with name, if known.
To = destination with domain from DNS/SNI and category in brackets.
Protocol / Packets / Volume / Last / Country (flag) = details.
Recognised services: DNS (with DNS server), DoT (port 853), DoH (dns.google/cloudflare-dns.com), mDNS (e.g. _airplay._tcp.local) and SSDP (UPnP device descriptions).
Below the connections are the protocol bar, the percentage distribution and the line DNS servers in use (up to four servers).

• Click a device to filter; click it again or use Filter: all to clear. Double-click opens the device profile. Start and Info are on top, Analysis and FB below; the five options sit next to them in two rows. Clicking FB opens the maximized window with box events, TR-064 and a capture button that opens the box capture page in the browser.
• The search field above the table searches all connections by name, domain, IP or protocol.
• Click a column header to sort; click again to reverse. Sorting and scroll position survive updates.
• HTML export saves the connections and the percentage distribution as an HTML file in the computer subfolder (local only).
• Names and vendors come from the box, DHCP host names, DNS answers (IP to domain) or local storage - no manual entry needed.
• Payload switch (off by default): shows the Payload tab in the analysis window with plain text from DNS, HTTP, MQTT and NTP. Each entry has a type, details (e.g. query type and answer IPs for DNS, method/status/server for HTTP, MQTT topic, NTP version), warnings (NXDOMAIN, DNS tunnelling suspicion, basic auth or credentials in clear text, WebSocket) and the number of removed sensitive fields; the detail view adds host, user agent, status, content type, MQTT topic or DNS query/answers. The search box filters by device, target, type or keyword; the payload export saves everything redacted as an HTML file in the computer subfolder. Cookies, tokens and passwords are removed; nothing is logged. TLS content stays encrypted and is not shown.

BOTTOM LEFT
Per device = each device with vendor and packet count. Column widths are adjustable; the system hint is in the device profile. «Random MAC» marks privacy mode. Double-click opens the device profile. Log = events and errors.
DEVICE PROFILE (double-click a device in Connections or Per device)
Shows live: name, IP, MAC, vendor, suspected system, status, first and last contact, packets, volume, current rate, content categories, detected services and DNS servers. Also HTTP user agent/status codes, HTTP server headers of devices in the network, TCP counters (SYN/SYN-ACK/RST/retries/no reply), TLS JA3 fingerprint with version/ALPN/GREASE, DHCP lease with router/DNS/domain/client ID and broadcast/multicast load. Below are ALL destinations with resolved name/domain, IP, category, protocol, upload, download, packets, country (flag) and last contact (full date/time) - with search, HTML export and individually resizable column widths. The divider between the upper facts area and the destination table is draggable and its position is saved. A small chart above the destination table shows the device activity over time (2-second intervals); below it the number of destinations and protocol colours as in the main window. Right-click a destination: search the IP in the default browser (DuckDuckGo by default, configurable under [Search] in the INI), open http://IP or copy the IP. Window position and size are saved; both extra windows open maximized by default and follow the light/dark theme.
EXTRA WINDOWS (buttons 'Analysis' and 'FB' below Start/Info; Analysis also via clicking a Windows notification): 'Analysis' shows Issues and Payload, the maximized 'FB' window shows box events, TR-064 and a capture button that opens the browser. Position and size are saved; both windows follow the light/dark theme. The Info window has a clickable link to https://github.com/FPAA/FB-Live-Monitor at the bottom.
Issues = collected errors and warnings (newest first), coloured by severity. Right-click an issue shows details (device, facts, related connections, log excerpt), filters the device, opens its profile, jumps to the log or copies the message. The issues export saves all messages as an HTML file in the computer subfolder; entries are never deleted automatically, the search box filters by text, type or time. Unusual packets are reported too: ICMP unreachable/redirect/time exceeded and DNS errors (e.g. NXDOMAIN). DoH/DoT hints show encrypted DNS at an external provider - once per device and target. MAC changes on the same IP, port scans (many ports in 10 seconds), SYN without SYN-ACK, RST without connection, HTTP 5xx errors and a second DHCP server are reported as well. With 'Notify' enabled in the header, every new issue and every new device also appears as a Windows notification near the clock - even when minimized; clicking the message opens the analysis window on the Issues tab.
Box events = messages from the box log (UI #/log), read via data.lua?page=log with the existing session and refreshed about once a minute - with search and HTML export.
TR-064 is loaded on connect and refreshed about once a minute. The box device list is a table with the columns name, IP, MAC, profile, WAN, Wi-Fi/LAN connection, band, speed and Wi-Fi details (connection and data rate directly from `X_AVM-DE_GetSpecificHostEntryByIP`, if the box reports them), plus parental-control blocks and all readable Wi-Fi values of each radio module. Under 'Switches' all read-only settings and states of the box are listed (security, remote access, UPnP, MyFritz, DHCP, WAN, WLAN, storage, telephony, system) - without passwords and without any changes; they are included in the TR-064 HTML export. The table height can be dragged at the divider, column widths are resizable (row height stays fixed); clicking a column header sorts, IP addresses numerically (192.168.1.10 before .11). Height, widths and sort order are saved. The device profile has the destination list with search and HTML export.

TRAFFIC OVER TIME
The chart at the top left shows traffic of the last two minutes (2-second intervals) as an area; start and end times are at the bottom, the peak at the top right.",

@"All files are portable in a subfolder named after the computer running the program. The whole program folder can be moved.

settings.txt = theme, GeoIP, payload and notify switches, box address, user name, window positions (also the device profile), interface favourite and discovered interfaces per box model (ifaces_...).
FB-Live-Monitor.ini = categories, vendor rules, MAC prefixes and the browser search URL (freely editable, loaded at startup).
fb_devices.txt = device data in one file: [Names] IP=name, [Macs] IP=MAC for vendor display, [Known] known IPs as a basis for the New device on the network message.
geo_cache.txt = country for public IPs so they are not queried again.
FBLM_monitor.log = events, errors and messages - no passwords, no session ID, no connection data.

The theme is saved immediately when switched; window sizes are saved on close.",

@"No traffic? Use interface all. lan0 only sees LAN ports; if the PC uses Wi-Fi, its own packets are missing. internet shows destinations but not the internal client.

Box locked? Too many failed attempts lock the box briefly. The app waits and retries automatically - take a break.

No device name? The box does not know the device under this IP or reverse DNS returns nothing (common with IoT devices and phones). Double-click the device to assign a name - it is stored permanently.

No country? RIPEstat (RIPE NCC, Netherlands) returns the country code over HTTPS. The app throttles requests (at most two in parallel), retries timeouts once immediately and other failures after 90 seconds. Successful lookups are cached.

LIMITATIONS - box model and firmware
Capture uses the /cgi-bin/capture_notimeout endpoint and login via login_sid.lua?version=2 (PBKDF2). Both are offered mainly by newer FRITZOS versions. Older firmware or other models may lack these endpoints or use different ones; the app tries several variants and reports failure in the Issues tab. By default only 64 bytes per packet (headers only: IP, port, flags) are transferred from the box (snaplen=64 in settings.txt) to keep the capture stream over Wi-Fi as small as possible. Optional BPF filter in settings.txt (capturefilter=not host <own-IP> to exclude your own PC and the capture feedback). Full packets / payload analysis: snaplen=1600 / 128. Volumes and rates still use the original packet length. On a Wi-Fi-connected PC, a LAN cable is still the cleanest solution because the capture stream shares the same half-duplex airtime as your upload.
Available interfaces and their numbers (all (3-0), lan0, wlan, guest ...) depend on model and firmware. The list is re-read at every login; missing interfaces cannot be selected.
Device lists from data.lua and UPnP are not equally complete on all models. If names or MACs are missing, the app falls back to local ARP and the OUI table. Guest Wi-Fi, mesh repeaters, client isolation or internal bridges can hide individual clients from the capture.
Hardware offloading and model-specific capture paths can omit traffic; broadcast, mDNS and SSDP are not forwarded on all firmware versions. The display therefore makes no claim of completeness.
Payload, HTTP user agent, JA3 and TLS-SNI require unencrypted headers/handshakes. With TLS 1.3, DoH/DoT and QUIC content stays encrypted; encrypted DNS also provides no answer names for the DNS cache.",

@"No proxy, no web server, no browser: the EXE connects directly to the FRITZBox.

The IP in the title is read locally from the box only (TR-064); with CGNAT it stays empty. Only public destination IPs are sent to RIPEstat (EU, HTTPS) for the country flags. No password, no local IPs, no device names, no domains, no ports.
Disable it with the GeoIP checkbox (online). All data and analysis stays local in the program folder.

The box password is never stored or written; the session ID (SID) stays in memory only. The log (FBLM_monitor.log) contains only events and errors - no passwords, no session ID, no connection data or device lists. Payload content never lands in a file.

The suspected operating system is derived passively from DHCP options, mDNS/SSDP text and the TTL value. TCP flags, TLS ClientHello (JA3), HTTP headers, DHCP lease options and broadcast counters are read only from the live capture. No devices are pinged or actively scanned and no extra queries are sent to the box; random MACs are detected only from the locally administered bit of the MAC address. DNS answers (A/AAAA) are kept in memory as IP-to-domain mappings for name resolution; this mapping is not stored. The right-click menu in the device profile opens the default browser only on your explicit action; without a click nothing leaves the PC."
            };
            string[] texts = Lang.English ? textsEn : textsDe;
            // Version = Release-Nummer - Build-Datum/-Uhrzeit der EXE
            texts[0] = texts[0].Replace("{VERSION}",
                "1.3.3 - " + File.GetLastWriteTime(Application.ExecutablePath).ToString("yy.MM.dd HH:mm", De));
            using (Form h = new Form())
            {
                h.Text = Lang.T("Hilfe - FB-Live-Monitor", "Help - FB-Live-Monitor");
                h.Size = new Size(760, 580);
                h.StartPosition = FormStartPosition.CenterParent;
                h.FormBorderStyle = FormBorderStyle.FixedDialog;
                h.MinimizeBox = false;
                h.MaximizeBox = false;
                h.ShowInTaskbar = false;
                h.BackColor = Theme.Bg;
                h.ForeColor = Theme.TextColor;
                    TabControl tc = new TabControl { Dock = DockStyle.Fill, BackColor = Theme.Bg, Padding = new Point(10, 6) };
                List<TextBox> helpBoxes = new List<TextBox>();
                tc.DrawMode = TabDrawMode.OwnerDrawFixed;
                tc.DrawItem += delegate(object sender, DrawItemEventArgs e)
                {
                    if (e.Index < 0 || e.Index >= tc.TabPages.Count) return;
                    Rectangle r = tc.GetTabRect(e.Index);
                    bool sel = e.Index == tc.SelectedIndex;
                    using (SolidBrush b = new SolidBrush(sel ? Theme.Card : Theme.Bg)) e.Graphics.FillRectangle(b, r);
                    TextRenderer.DrawText(e.Graphics, tc.TabPages[e.Index].Text, tc.Font, r,
                        sel ? Theme.TextColor : Theme.Muted,
                        TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
                };
                for (int i = 0; i < titles.Length; i++)
                {
                    TabPage page = new TabPage(titles[i]);
                    page.BackColor = Theme.Card;
                    page.ForeColor = Theme.TextColor;
                    Panel content = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Card, Padding = new Padding(16, 14, 16, 14) };
                    Label head = new Label
                    {
                        Text = titles[i], Dock = DockStyle.Top, Height = 30,
                        Font = new Font("Segoe UI", 13, FontStyle.Bold),
                        ForeColor = Theme.Light ? Color.FromArgb(22, 56, 107) : Color.FromArgb(125, 211, 252)
                    };
                    TextBox box = new TextBox
                    {
                        Multiline = true, ReadOnly = true, Dock = DockStyle.Fill,
                        ScrollBars = ScrollBars.Vertical, BorderStyle = BorderStyle.None,
                        BackColor = Theme.Card, ForeColor = Theme.TextColor,
                        Font = new Font("Segoe UI", 9.5f),
                        Text = texts[i].Replace("\r\n", "\n").Replace("\n", "\r\n"), WordWrap = true
                    };
                    helpBoxes.Add(box);
                    content.Controls.Add(box);
                    content.Controls.Add(head);
                    page.Controls.Add(content);
                    tc.TabPages.Add(page);
                }
                h.Controls.Add(tc);
                // Statt Schliessen-Button: Verweis auf das Projektrepository
                Panel foot = new Panel { Dock = DockStyle.Bottom, Height = 34, BackColor = Theme.Card };
                LinkLabel link = new LinkLabel
                {
                    Text = "https://github.com/FPAA/FB-Live-Monitor",
                    Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleCenter,
                    BackColor = Theme.Card, Font = new Font("Segoe UI", 9),
                    LinkColor = Theme.Light ? Color.FromArgb(37, 99, 235) : Color.FromArgb(125, 180, 255)
                };
                link.LinkClicked += delegate(object s, LinkLabelLinkClickedEventArgs e)
                {
                    try { System.Diagnostics.Process.Start(link.Text); } catch { }
                };
                foot.Controls.Add(link);
                h.Controls.Add(foot);
                h.KeyPreview = true;
                h.KeyDown += delegate(object s, KeyEventArgs e) { if (e.KeyCode == Keys.Escape) h.Close(); };
                h.CreateControl();
                Theme.ApplyWindow(h);
                h.Load += delegate { Theme.ApplyWindow(h); Theme.ApplyScroll(helpBoxes.ToArray()); };
                h.ShowDialog(this);
            }
        }

        // ---------------- UI Aktualisierung ----------------
        private long lastUiTicks = 0, lastTotalBytes = 0;
        private void UpdateTitle()
        {
            string ipPart = string.IsNullOrEmpty(publicIp) ? "" :
                (IsPublicIPv4(publicIp) ? " | IP " + publicIp : " | WAN " + publicIp);
            StringBuilder t = new StringBuilder();
            t.Append(Lang.T("Geräte", "Devices")).Append(": ").Append(state.HostCount());
            if (boxActiveCount > 0)
                t.Append(" (").Append(Lang.T("Box", "Box")).Append(": ").Append(boxActiveCount).Append(')');
            t.Append(ipPart);
            if (boxOnlineSince != DateTime.MinValue)
                t.Append(" | ").Append(Lang.T("Online seit", "Online since")).Append(' ')
                 .Append(boxOnlineSince.ToString("dd.MM.yyyy HH:mm", De));
            t.Append(" | ").Append(Lang.T("Gesamtlaufzeit", "Total uptime")).Append(": ")
             .Append(string.IsNullOrEmpty(boxUptimeValue) ? "-" : boxUptimeValue);
            t.Append(" | FBLM");
            Text = t.ToString();
        }

        // WAN-Info und aktive Geraete lokal von der FRITZBox (TR-064, Port 49000)
        private void ReadBoxWanInfo(string box, string sid, string user, string password,
                                    out string ip, out long uptime, out int active)
        {
            string sidAuth = "AVM-SID " + sid;
            string basic = "Basic " + Convert.ToBase64String(
                Encoding.GetEncoding("ISO-8859-1").GetBytes(user + ":" + password));
            string urn = "urn:dslforum-org:service:WANIPConnection:1";
            Dictionary<string, string> wan = SoapAll(box, sidAuth, basic, "GetInfo", null, urn, "wanipconnection1", false);
            string val;
            wan.TryGetValue("NewExternalIPAddress", out val);
            ip = val;
            string up;
            wan.TryGetValue("NewUptime", out up);
            uptime = 0;
            if (long.TryParse(up, out uptime) && uptime > 0)
                boxOnlineSince = DateTime.Now.AddSeconds(-uptime);

            // Hosts1: NewHostNumberOfEntries + NewActive pro Geraet
            string n = SoapValue(box, sidAuth, basic, "GetHostNumberOfEntries", "NewHostNumberOfEntries", null,
                "urn:dslforum-org:service:Hosts:1", "hosts");
            int count;
            active = 0;
            if (int.TryParse(n, out count))
                for (int i = 0; i < count && i < 200; i++)
                {
                    string a = SoapValue(box, sidAuth, basic, "GetGenericHostEntry", "NewActive",
                        "<NewIndex>" + i + "</NewIndex>", "urn:dslforum-org:service:Hosts:1", "hosts");
                    if (a == "1") active++;
                }
            if (active > 0) boxActiveCount = active;
        }

        // HTTP-Digest selbst berechnen (FRITZ!OS verlangt Digest, nicht Basic)
        private static string Md5Hex(string s)
        {
            MD5 md5 = MD5.Create();
            byte[] hash = md5.ComputeHash(Encoding.UTF8.GetBytes(s));
            md5.Dispose();
            return BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
        }

        private static string DigestHeader(string challenge, string user, string password, string method, string uri)
        {
            string realm = Regex.Match(challenge, "realm=\"([^\"]+)\"").Groups[1].Value;
            string nonce = Regex.Match(challenge, "nonce=\"([^\"]+)\"").Groups[1].Value;
            string opaque = Regex.Match(challenge, "opaque=\"([^\"]+)\"").Groups[1].Value;
            string qop = Regex.Match(challenge, "qop=\"?([A-Za-z,-]+)\"?").Groups[1].Value;
            if (qop.IndexOf(',') > 0) qop = qop.Split(',')[0].Trim();
            string nc = "00000001";
            string cnonce = Guid.NewGuid().ToString("N").Substring(0, 8);
            string ha1 = Md5Hex(user + ":" + realm + ":" + password);
            string ha2 = Md5Hex(method + ":" + uri);
            string response = qop.Length > 0
                ? Md5Hex(ha1 + ":" + nonce + ":" + nc + ":" + cnonce + ":" + qop + ":" + ha2)
                : Md5Hex(ha1 + ":" + nonce + ":" + ha2);
            StringBuilder h = new StringBuilder("Digest username=\"").Append(user).Append("\", realm=\"").Append(realm)
                .Append("\", nonce=\"").Append(nonce).Append("\", uri=\"").Append(uri)
                .Append("\", response=\"").Append(response).Append("\", algorithm=MD5");
            if (qop.Length > 0)
                h.Append(", qop=").Append(qop).Append(", nc=").Append(nc).Append(", cnonce=\"").Append(cnonce).Append('"');
            if (opaque.Length > 0) h.Append(", opaque=\"").Append(opaque).Append('"');
            return h.ToString();
        }

        // WLAN-Client-Details der Box fuer das Geraeteprofil (TR-064)
        private void LoadWlanInfo(string ip)
        {
            if (string.IsNullOrEmpty(ip)) return;
            try
            {
                string box = txtBox.Text.Trim().TrimEnd('/');
                string sidAuth = "AVM-SID " + (currentSid ?? "");
                string basic = "Basic " + Convert.ToBase64String(
                    Encoding.GetEncoding("ISO-8859-1").GetBytes(txtUser.Text.Trim() + ":" + txtPw.Text));
                Dictionary<string, string> d = SoapAll(box, sidAuth, basic,
                    "X_AVM-DE_GetSpecificAssociatedDeviceInfoByIp",
                    "<NewAssociatedDeviceIPAddress>" + ip + "</NewAssociatedDeviceIPAddress>",
                    "urn:dslforum-org:service:WLANConfiguration:1", "wlanconfig1", false);
                string speed, sig, width, auth;
                d.TryGetValue("NewX_AVM-DE_Speed", out speed);
                d.TryGetValue("NewX_AVM-DE_SignalStrength", out sig);
                d.TryGetValue("NewX_AVM-DE_ChannelWidth", out width);
                d.TryGetValue("NewAssociatedDeviceAuthState", out auth);
                if (string.IsNullOrEmpty(speed) && string.IsNullOrEmpty(sig)) return;
                string line = "WLAN: " + Lang.T("Tempo", "Speed") + " " + (speed ?? "-") + " Mbit/s · " +
                              Lang.T("Signal", "Signal") + " " + (sig ?? "-") + "% · " +
                              Lang.T("Kanalbreite", "Channel width") + " " + (width ?? "-") + " MHz · " +
                              Lang.T("authentifiziert", "authenticated") + " " + (auth == "1" ? Lang.T("ja", "yes") : Lang.T("nein", "no"));
                BeginInvoke(new Action(delegate
                {
                    wlanCache[ip] = line;
                    if (profileForm != null && !profileForm.IsDisposed && profileForm.Ip == ip)
                        profileForm.RefreshData();
                }));
            }
            catch { }
        }

        // Erst mit der SID der laufenden Sitzung versuchen, dann mit Basic-Auth
        private string SoapValue(string box, string sidAuth, string basic, string action, string tag,
                                 string argument, string service, string control)
        {
            Dictionary<string, string> vals = SoapAll(box, sidAuth, basic, action, argument, service, control, true);
            string v;
            return vals.TryGetValue(tag, out v) ? v : null;
        }

        // Alle Felder einer SOAP-Antwort: ein Aufruf liefert viele Werte
        private Dictionary<string, string> SoapAll(string box, string sidAuth, string basic, string action,
                                                   string argument, string service, string control, bool logFailure,
                                                   int timeout = 4000)
        {
            Dictionary<string, string> res = new Dictionary<string, string>();
            Uri u;
            try { u = new Uri(box); }
            catch { return res; }
            // fritzbox.local liefert hier keine SOAP-Antwort -> private IPv4 verwenden
            string host = u.Host;
            IPAddress parsed;
            if (!IPAddress.TryParse(host, out parsed))
                try
                {
                    IPAddress v4 = Dns.GetHostAddresses(host).FirstOrDefault(a =>
                        a.AddressFamily == AddressFamily.InterNetwork && Tools.IsPrivate(a.ToString()));
                    if (v4 != null) host = v4.ToString();
                }
                catch { }
            string urn = service.StartsWith("urn:", StringComparison.OrdinalIgnoreCase)
                ? service : "urn:schemas-upnp-org:service:" + service;
            string url = u.Scheme + "://" + host + ":49000/upnp/control/" + control;
            string soap = "<?xml version=\"1.0\" encoding=\"utf-8\"?>" +
                "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" " +
                "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">" +
                "<s:Body><u:" + action + " xmlns:u=\"" + urn + "\">" +
                (argument ?? "") + "</u:" + action + "></s:Body></s:Envelope>";
            byte[] body = Encoding.UTF8.GetBytes(soap);
            string sidOnly = sidAuth.StartsWith("AVM-SID ") ? sidAuth.Substring(8) : "";
            string dec = "";
            try { dec = Encoding.GetEncoding("ISO-8859-1").GetString(Convert.FromBase64String(basic.Substring(6))); }
            catch { }
            int ci = dec.IndexOf(':');
            string digUser = ci > 0 ? dec.Substring(0, ci) : "", digPass = ci > 0 ? dec.Substring(ci + 1) : "";
            string digestChallenge = "";
            // Hosts:1 antwortet nur OHNE Authorization - daher zuerst anonym probieren
            foreach (string auth in new string[] { "", "DIGEST", sidAuth, basic, "COOKIE" })
            {
                if (auth == "COOKIE" && sidOnly.Length == 0) continue;
                if (auth == "DIGEST" && digUser.Length == 0) continue;
                if (auth.EndsWith(" ")) continue;
                try
                {
                    string reqUrl = url + (auth == "COOKIE" ? "?sid=" + Uri.EscapeDataString(sidOnly) : "");
                    HttpWebRequest r = (HttpWebRequest)WebRequest.Create(reqUrl);
                    r.Method = "POST";
                    r.Timeout = timeout; r.ReadWriteTimeout = timeout; r.Proxy = null;
                    r.ContentType = "text/xml; charset=\"utf-8\"";
                    r.Headers["SOAPACTION"] = "\"" + urn + "#" + action + "\"";
                    if (auth == "DIGEST")
                    {
                        if (digestChallenge.Length == 0 || digUser.Length == 0) continue;
                        r.Headers["Authorization"] = DigestHeader(digestChallenge, digUser, digPass, "POST", new Uri(reqUrl).PathAndQuery);
                    }
                    else if (auth == "COOKIE") r.Headers["Cookie"] = "sid=" + sidOnly;
                    else if (auth.Length > 0) r.Headers["Authorization"] = auth;
                    r.ContentLength = body.Length;
                    using (Stream st = r.GetRequestStream()) st.Write(body, 0, body.Length);
                    using (HttpWebResponse resp = (HttpWebResponse)r.GetResponse())
                    using (StreamReader sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8))
                    {
                        string xml = sr.ReadToEnd();
                        foreach (Match m in Regex.Matches(xml,
                            "<(?:[A-Za-z0-9_-]+:)?([A-Za-z0-9_-]+)>([^<]+)</(?:[A-Za-z0-9_-]+:)?\\1>"))
                            if (!res.ContainsKey(m.Groups[1].Value))
                                res[m.Groups[1].Value] = m.Groups[2].Value.Trim();
                    }
                    if (res.Count > 0) return res;
                }
                catch (WebException wex)
                {
                    if (wex.Response != null)
                    {
                        int code = (int)((HttpWebResponse)wex.Response).StatusCode;
                        // SOAP-Fehler oder Dienst nicht vorhanden: keine weiteren Auth-Versuche
                        if (code == 500 || code == 404 || code == 501) break;
                        if (digestChallenge.Length == 0)
                            digestChallenge = wex.Response.Headers["WWW-Authenticate"] ?? "";
                    }
                    else break;   // Verbindungsfehler nicht 5x wiederholen
                }
                catch { break; }
            }
            if (logFailure) Log("TR-064 " + action + " nicht lesbar");
            return res;
        }

        private static string StripNew(string k)
        {
            return k.StartsWith("New", StringComparison.Ordinal) ? k.Substring(3) : k;
        }

        // Einmalig auf private IPv4 normalisieren: verhindert doppelte Anmeldungen
        // ueber IPv4 und IPv6 (Happy-Eyeballs/Retry) im Box-Log
        private static string BoxBaseUrl(string box)
        {
            box = (box ?? "").Trim().TrimEnd('/');
            try
            {
                Uri u = new Uri(box);
                IPAddress ip;
                if (!IPAddress.TryParse(u.Host, out ip))
                {
                    IPAddress v4 = Dns.GetHostAddresses(u.Host).FirstOrDefault(a =>
                        a.AddressFamily == AddressFamily.InterNetwork && Tools.IsPrivate(a.ToString()));
                    if (v4 != null) return u.Scheme + "://" + v4;
                }
            }
            catch { }
            return box;
        }

        // Box-URL auf private IPv4 normalisieren (fritzbox.local loest der HTTP-Client nicht immer auf)
        private static string NormBoxUrl(string box, string path)
        {
            string url = path.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                         path.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
                ? path : box.TrimEnd('/') + (path.StartsWith("/") ? "" : "/") + path;
            try
            {
                Uri u = new Uri(url);
                IPAddress ip;
                if (!IPAddress.TryParse(u.Host, out ip))
                {
                    IPAddress v4 = Dns.GetHostAddresses(u.Host).FirstOrDefault(a =>
                        a.AddressFamily == AddressFamily.InterNetwork && Tools.IsPrivate(a.ToString()));
                    if (v4 != null) url = u.Scheme + "://" + v4 + u.PathAndQuery;
                }
            }
            catch { }
            return url;
        }

        // Feld aus der HostListe der Box, auch mit X_AVM-DE_-Praefix
        private static string HostVal(Dictionary<string, string> f, params string[] keys)
        {
            if (f == null) return null;
            foreach (string k in keys)
                foreach (KeyValuePair<string, string> kv in f)
                    if (kv.Key.Equals(k, StringComparison.OrdinalIgnoreCase) ||
                        kv.Key.EndsWith("_" + k, StringComparison.OrdinalIgnoreCase) ||
                        kv.Key.EndsWith(k, StringComparison.OrdinalIgnoreCase))
                        return kv.Value;
            return null;
        }

        private static string HostSummary(Dictionary<string, string> f)
        {
            if (f == null) return "";
            List<string> p = new List<string>();
            string v = HostVal(f, "WLANStandard", "Standard");
            if (v != null) p.Add(v.IndexOf("ax", StringComparison.OrdinalIgnoreCase) >= 0 ? "Wi-Fi 6" : v);
            v = HostVal(f, "ChannelWidth");
            if (v != null) p.Add(v + (v.IndexOf("MHz", StringComparison.OrdinalIgnoreCase) >= 0 ? "" : " MHz"));
            v = HostVal(f, "SignalStrength");
            if (v != null) p.Add(Lang.T("Signal", "Signal") + " " + v + "%");
            return string.Join(" · ", p.ToArray());
        }

        private static List<KeyValuePair<string, Dictionary<string, string>>> ParseHostList(string xml)
        {
            List<KeyValuePair<string, Dictionary<string, string>>> res =
                new List<KeyValuePair<string, Dictionary<string, string>>>();
            if (string.IsNullOrEmpty(xml)) return res;
            foreach (Match hm in Regex.Matches(xml, @"(?is)<host>(.*?)</host>"))
            {
                Dictionary<string, string> f = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (Match m in Regex.Matches(hm.Groups[1].Value, @"<([A-Za-z0-9_-]+)>([^<]+)</\1>"))
                    if (!f.ContainsKey(m.Groups[1].Value)) f[m.Groups[1].Value] = m.Groups[2].Value.Trim();
                if (f.Count == 0) continue;
                res.Add(new KeyValuePair<string, Dictionary<string, string>>(
                    HostVal(f, "IPAddress") ?? HostVal(f, "MACAddress") ?? "?", f));
            }
            return res;
        }

        private static readonly Dictionary<string, DateTime> wlanFailUntil = new Dictionary<string, DateTime>();

        private static bool IsWlanLike(string s)
        {
            if (string.IsNullOrEmpty(s)) return true;
            return s.IndexOf("WLAN", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   s.StartsWith("802.11", StringComparison.OrdinalIgnoreCase);
        }

        private static string NormalizeBand(string s)
        {
            if (string.IsNullOrEmpty(s)) return null;
            if (s.IndexOf("GHz", StringComparison.OrdinalIgnoreCase) >= 0) return s;
            int mhz;
            if (int.TryParse(s, out mhz))
            {
                if (mhz >= 6000) return "6 GHz";
                if (mhz >= 5000) return "5 GHz";
                if (mhz >= 2000) return "2,4 GHz";
            }
            return s;
        }

        private static string BandFromPort(string port)
        {
            if (string.IsNullOrEmpty(port)) return null;
            if (port.IndexOf("2,4", StringComparison.OrdinalIgnoreCase) >= 0 ||
                port.IndexOf("2.4", StringComparison.OrdinalIgnoreCase) >= 0) return "2,4 GHz";
            if (port.IndexOf("6 GHz", StringComparison.OrdinalIgnoreCase) >= 0) return "6 GHz";
            if (port.IndexOf("5 GHz", StringComparison.OrdinalIgnoreCase) >= 0 ||
                port.IndexOf("5G", StringComparison.OrdinalIgnoreCase) >= 0) return "5 GHz";
            return null;
        }

        private static string WlanVal(Dictionary<string, string> d, params string[] keys)
        {
            if (d == null) return null;
            foreach (string k in keys)
            {
                string v;
                if (d.TryGetValue(k, out v) && !string.IsNullOrEmpty(v)) return v.Trim();
            }
            return null;
        }

        private static string WlanSummary(Dictionary<string, string> d)
        {
            if (d == null) return "";
            List<string> parts = new List<string>();
            string std = WlanVal(d, "NewX_AVM-DE_Standard", "NewStandard", "Standard");
            if (std != null)
            {
                string s = std.ToLowerInvariant();
                parts.Add(s.Contains("ax") ? "Wi-Fi 6" : s.Contains("ac") ? "Wi-Fi 5" :
                          s.Contains("n") ? "Wi-Fi 4" : s.Contains("g") ? "Wi-Fi 3" : std);
            }
            string w = WlanVal(d, "NewX_AVM-DE_ChannelWidth", "ChannelWidth");
            if (w != null) parts.Add(w + " MHz");
            string sig = WlanVal(d, "NewX_AVM-DE_SignalStrength", "SignalStrength");
            if (sig != null) parts.Add(Lang.T("Signal", "Signal") + " " + sig + "%");
            string auth = WlanVal(d, "NewAssociatedDeviceAuthState", "AssociatedDeviceAuthState");
            if (auth == "0") parts.Add(Lang.T("nicht authentifiziert", "not authenticated"));
            return string.Join(" · ", parts.ToArray());
        }

        // WLAN-Details eines Geraets: alle Funkmodule der Box, per IP und MAC probieren
        private Dictionary<string, string> QueryWlanInfo(string box, string sidAuth, string basic,
                                                         string action, string argument, int inst)
        {
            Dictionary<string, string> d = SoapAll(box, sidAuth, basic, action, argument,
                "urn:dslforum-org:service:WLANConfiguration:" + inst, "wlanconfig" + inst, false);
            return WlanVal(d, "NewX_AVM-DE_Speed", "Speed") != null ? d : null;
        }

        private Dictionary<string, string> WlanInfoOf(string box, string sidAuth, string basic,
                                                      string ip, string mac, out int inst)
        {
            for (inst = 1; inst <= 4; inst++)
            {
                if (!string.IsNullOrEmpty(ip))
                {
                    Dictionary<string, string> d = QueryWlanInfo(box, sidAuth, basic,
                        "X_AVM-DE_GetSpecificAssociatedDeviceInfoByIp",
                        "<NewAssociatedDeviceIPAddress>" + ip + "</NewAssociatedDeviceIPAddress>", inst);
                    if (d != null) return d;
                }
                if (!string.IsNullOrEmpty(mac))
                {
                    Dictionary<string, string> d = QueryWlanInfo(box, sidAuth, basic,
                        "X_AVM-DE_GetSpecificAssociatedDeviceInfoByMac",
                        "<NewAssociatedDeviceMACAddress>" + mac + "</NewAssociatedDeviceMACAddress>", inst);
                    if (d != null) return d;
                }
            }
            inst = 0;
            return null;
        }

        // Rein lesende Get-Aktionen aller Dienste laut tr64desc.xml/SCPD der Box.
        // Keine Set*-Aktionen, keine Passwoerter/Zugangsdaten.
        private static readonly string[][] SwitchQueries = new string[][]
        {
            // Sicherheit / Zugriff
            new[] { "Sicherheit", "LANConfigSecurity", "lanconfigsecurity", "GetInfo" },
            new[] { "Sicherheit", "LANConfigSecurity", "lanconfigsecurity", "X_AVM-DE_GetAnonymousLogin" },
            new[] { "Sicherheit", "LANConfigSecurity", "lanconfigsecurity", "X_AVM-DE_GetCurrentUser" },
            new[] { "Sicherheit", "UserInterface", "userif", "GetInfo" },
            new[] { "Sicherheit", "UserInterface", "userif", "X_AVM-DE_GetInfo" },
            new[] { "Sicherheit", "UserInterface", "userif", "X_AVM-DE_GetInternationalConfig" },
            new[] { "Sicherheit", "X_AVM-DE_Auth", "x_auth", "GetInfo" },
            new[] { "Sicherheit", "X_AVM-DE_Auth", "x_auth", "GetState" },
            new[] { "Sicherheit", "DeviceConfig", "deviceconfig", "X_AVM-DE_GetSupportDataEnable" },
            new[] { "Sicherheit", "DeviceConfig", "deviceconfig", "X_AVM-DE_GetSupportDataInfo" },
            new[] { "Sicherheit", "DeviceConfig", "deviceconfig", "X_AVM-DE_GetUserAgreement" },
            new[] { "Sicherheit", "ManagementServer", "mgmsrv", "GetInfo" },
            new[] { "Sicherheit", "ManagementServer", "mgmsrv", "X_AVM-DE_GetTR069FirmwareDownloadEnabled" },
            new[] { "Sicherheit", "DeviceInfo", "deviceinfo", "GetSecurityPort" },
            new[] { "Sicherheit", "Layer3Forwarding", "layer3forwarding", "GetDefaultConnectionService" },
            new[] { "Sicherheit", "Layer3Forwarding", "layer3forwarding", "GetForwardNumberOfEntries" },
            // Fernzugriff / Cloud / UPnP
            new[] { "Fernzugriff", "X_AVM-DE_RemoteAccess", "x_remote", "GetInfo" },
            new[] { "Fernzugriff", "X_AVM-DE_RemoteAccess", "x_remote", "GetDDNSInfo" },
            new[] { "Fernzugriff", "X_AVM-DE_RemoteAccess", "x_remote", "GetDDNSProviders" },
            new[] { "Fernzugriff", "X_AVM-DE_MyFritz", "x_myfritz", "GetInfo" },
            new[] { "Fernzugriff", "X_AVM-DE_MyFritz", "x_myfritz", "GetNumberOfServices" },
            new[] { "Fernzugriff", "X_AVM-DE_UPnP", "x_upnp", "GetInfo" },
            new[] { "Fernzugriff", "X_AVM-DE_USPController", "x_uspcontroller", "GetInfo" },
            new[] { "Fernzugriff", "X_AVM-DE_USPController", "x_uspcontroller", "GetUSPMyFRITZEnable" },
            new[] { "Fernzugriff", "X_AVM-DE_USPController", "x_uspcontroller", "GetUSPControllerNumberOfEntries" },
            new[] { "Fernzugriff", "X_AVM-DE_AppSetup", "x_appsetup", "GetConfig" },
            new[] { "Fernzugriff", "X_AVM-DE_AppSetup", "x_appsetup", "GetAppRemoteInfo" },
            new[] { "Fernzugriff", "X_AVM-DE_AppSetup", "x_appsetup", "GetAppMessageFilter" },
            // Heimnetz / DHCP
            new[] { "Heimnetz", "LANHostConfigManagement", "lanhostconfigmgm", "GetInfo" },
            new[] { "Heimnetz", "LANHostConfigManagement", "lanhostconfigmgm", "GetAddressRange" },
            new[] { "Heimnetz", "LANHostConfigManagement", "lanhostconfigmgm", "GetIPRoutersList" },
            new[] { "Heimnetz", "LANHostConfigManagement", "lanhostconfigmgm", "GetSubnetMask" },
            new[] { "Heimnetz", "LANHostConfigManagement", "lanhostconfigmgm", "GetDNSServers" },
            new[] { "Heimnetz", "LANHostConfigManagement", "lanhostconfigmgm", "GetIPInterfaceNumberOfEntries" },
            new[] { "Heimnetz", "LANEthernetInterfaceConfig", "lanethernetifcfg", "GetInfo" },
            new[] { "Heimnetz", "LANEthernetInterfaceConfig", "lanethernetifcfg", "GetStatistics" },
            new[] { "Heimnetz", "Hosts", "hosts", "GetHostNumberOfEntries" },
            new[] { "Heimnetz", "Hosts", "hosts", "X_AVM-DE_GetInfo" },
            new[] { "Heimnetz", "Hosts", "hosts", "X_AVM-DE_GetChangeCounter" },
            new[] { "Heimnetz", "Hosts", "hosts", "X_AVM-DE_GetMeshListPath" },
            new[] { "Heimnetz", "X_AVM-DE_HostFilter", "x_hostfilter", "GetFilterProfiles" },
            new[] { "Heimnetz", "X_AVM-DE_HostFilter", "x_hostfilter", "GetTicketIDStatus" },
            // WAN / Internet
            new[] { "WAN", "WANIPConnection", "wanipconnection1", "GetInfo" },
            new[] { "WAN", "WANIPConnection", "wanipconnection1", "GetStatusInfo" },
            new[] { "WAN", "WANIPConnection", "wanipconnection1", "GetNATRSIPStatus" },
            new[] { "WAN", "WANIPConnection", "wanipconnection1", "GetConnectionTypeInfo" },
            new[] { "WAN", "WANIPConnection", "wanipconnection1", "GetExternalIPAddress" },
            new[] { "WAN", "WANIPConnection", "wanipconnection1", "GetPortMappingNumberOfEntries" },
            new[] { "WAN", "WANPPPConnection", "wanpppconn1", "GetInfo" },
            new[] { "WAN", "WANPPPConnection", "wanpppconn1", "GetStatusInfo" },
            new[] { "WAN", "WANPPPConnection", "wanpppconn1", "GetNATRSIPStatus" },
            new[] { "WAN", "WANPPPConnection", "wanpppconn1", "GetExternalIPAddress" },
            new[] { "WAN", "WANPPPConnection", "wanpppconn1", "GetPortMappingNumberOfEntries" },
            new[] { "WAN", "WANPPPConnection", "wanpppconn1", "X_AVM-DE_GetAutoDisconnectTimeSpan" },
            new[] { "WAN", "WANCommonInterfaceConfig", "wancommonifconfig1", "GetCommonLinkProperties" },
            new[] { "WAN", "WANCommonInterfaceConfig", "wancommonifconfig1", "X_AVM-DE_GetAddonInfos" },
            new[] { "WAN", "WANCommonInterfaceConfig", "wancommonifconfig1", "X_AVM-DE_GetFallbackProtectionInfo" },
            new[] { "WAN", "WANCommonInterfaceConfig", "wancommonifconfig1", "X_AVM-DE_GetActiveProvider" },
            new[] { "WAN", "WANCommonInterfaceConfig", "wancommonifconfig1", "X_AVM-DE_GetWANMacAddressList" },
            new[] { "WAN", "WANEthernetLinkConfig", "wanethlinkconfig1", "GetEthernetLinkStatus" },
            new[] { "WAN", "X_AVM-DE_WANMobileConnection", "x_wanmobileconn", "GetInfo" },
            new[] { "WAN", "X_AVM-DE_WANMobileConnection", "x_wanmobileconn", "GetInfoEx" },
            new[] { "WAN", "X_AVM-DE_WANMobileConnection", "x_wanmobileconn", "GetAccessTechnology" },
            new[] { "WAN", "X_AVM-DE_WANMobileConnection", "x_wanmobileconn", "GetPreferredAccessTechnology" },
            new[] { "WAN", "X_AVM-DE_WANMobileConnection", "x_wanmobileconn", "GetEnabledBandCapabilities" },
            new[] { "WAN", "X_AVM-DE_WANMobileConnection", "x_wanmobileconn", "GetBandCapabilities" },
            // Speicher / Media
            new[] { "Speicher", "X_AVM-DE_Storage", "x_storage", "GetInfo" },
            new[] { "Speicher", "X_AVM-DE_WebDAVClient", "x_webdav", "GetInfo" },
            new[] { "Speicher", "X_AVM-DE_Media", "x_media", "GetInfo" },
            new[] { "Speicher", "X_AVM-DE_Media", "x_media", "GetDVBCEnable" },
            new[] { "Speicher", "X_AVM-DE_Media", "x_media", "GetSearchProgress" },
            new[] { "Speicher", "X_AVM-DE_Filelinks", "x_filelinks", "GetNumberOfFilelinkEntries" },
            // Telefonie / DECT / AB
            new[] { "Telefonie", "X_AVM-DE_OnTel", "x_contact", "GetInfo" },
            new[] { "Telefonie", "X_AVM-DE_OnTel", "x_contact", "GetNumberOfEntries" },
            new[] { "Telefonie", "X_AVM-DE_OnTel", "x_contact", "GetNumberOfDeflections" },
            new[] { "Telefonie", "X_AVM-DE_TAM", "x_tam", "GetInfo" },
            new[] { "Telefonie", "X_AVM-DE_TAM", "x_tam", "GetList" },
            new[] { "Telefonie", "X_AVM-DE_Dect", "x_dect", "GetNumberOfDectEntries" },
            new[] { "Telefonie", "X_AVM-DE_Dect", "x_dect", "GetDectListPath" },
            new[] { "Telefonie", "X_VoIP", "x_voip", "GetInfo" },
            new[] { "Telefonie", "X_VoIP", "x_voip", "GetVoIPEnableCountryCode" },
            new[] { "Telefonie", "X_VoIP", "x_voip", "GetVoIPEnableAreaCode" },
            new[] { "Telefonie", "X_VoIP", "x_voip", "GetVoIPCommonCountryCode" },
            new[] { "Telefonie", "X_VoIP", "x_voip", "GetVoIPCommonAreaCode" },
            new[] { "Telefonie", "X_VoIP", "x_voip", "X_AVM-DE_GetVoIPStatus" },
            new[] { "Telefonie", "X_VoIP", "x_voip", "X_AVM-DE_GetNumberOfClients" },
            new[] { "Telefonie", "X_VoIP", "x_voip", "X_AVM-DE_GetNumberOfNumbers" },
            new[] { "Telefonie", "X_VoIP", "x_voip", "X_AVM-DE_GetNumberOfAlarmClocks" },
            new[] { "Telefonie", "X_VoIP", "x_voip", "GetMaxVoIPNumbers" },
            new[] { "Telefonie", "X_VoIP", "x_voip", "GetExistingVoIPNumbers" },
            // Sonstiges
            new[] { "System", "Time", "time", "GetInfo" },
            new[] { "System", "DeviceInfo", "deviceinfo", "GetInfo" },
            new[] { "System", "X_AVM-DE_Speedtest", "x_speedtest", "GetInfo" },
            new[] { "System", "X_AVM-DE_Speedtest", "x_speedtest", "GetStatistics" },
            new[] { "System", "X_AVM-DE_Homeauto", "x_homeauto", "GetInfo" },
            new[] { "System", "X_AVM-DE_Homeplug", "x_homeplug", "GetNumberOfDeviceEntries" }
        };

        private static bool IsSensitiveKey(string k)
        {
            if (k == null) return true;
            return k.IndexOf("Password", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   k.IndexOf("Passphrase", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   k.IndexOf("WEPKey", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   k.IndexOf("PreSharedKey", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   k.IndexOf("UserName", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   k.IndexOf("Username", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   k.IndexOf("PersistentData", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   k.IndexOf("ConfigFile", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   k.IndexOf("DeviceLog", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   k.IndexOf("Email", StringComparison.OrdinalIgnoreCase) >= 0 ||
                   k.IndexOf("PhoneNumber", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        // Alle lesbaren Schalter/Statuswerte der Box (rein lesend, keine Zugangsdaten)
        private void ReadSwitchAction(string box, string sidAuth, string basic,
                                      string area, string service, string control, string action, List<string[]> rows)
        {
            string urn = "urn:dslforum-org:service:" + service + ":1";
            Dictionary<string, string> d = SoapAll(box, sidAuth, basic, action, null, urn, control, false, 1500);
            foreach (KeyValuePair<string, string> kv in d)
            {
                string k = StripNew(kv.Key);
                if (IsSensitiveKey(k) || string.IsNullOrEmpty(kv.Value)) continue;
                string v = kv.Value.Length > 400 ? kv.Value.Substring(0, 400) + "…" : kv.Value;
                rows.Add(new string[] { "Schalter", area + " · " + service + "." + k, v });
            }
        }

        private void ReadTr064Switches(string box, string sidAuth, string basic, List<string[]> rows)
        {
            foreach (string[] q in SwitchQueries)
                ReadSwitchAction(box, sidAuth, basic, q[0], q[1], q[2], q[3], rows);
            // Alle WLAN-Funkmodule: auch Band, Kanalbreite, Down-/Upstream (Speed / SpeedRX)
            string[] wlanActs = { "GetInfo", "GetChannelInfo", "GetBeaconAdvertisement",
                "X_AVM-DE_GetWLANExtInfo", "X_AVM-DE_GetWPSInfo", "X_AVM-DE_GetWLANConnectionInfo",
                "X_AVM-DE_GetNightControl", "X_AVM-DE_GetIPTVOptimized", "GetStatistics", "GetTotalAssociations" };
            for (int wi = 1; wi <= 4; wi++)
                foreach (string a in wlanActs)
                    ReadSwitchAction(box, sidAuth, basic, "WLAN" + wi, "WLANConfiguration", "wlanconfig" + wi, a, rows);
        }

        // Alle verfügbaren TR-064-Werte der Box sammeln (kein Passwort wird gespeichert)
        private void LoadTr064Info(string box, string sid, string user, string password)
        {
            string sidAuth = "AVM-SID " + sid;
            string basic = "Basic " + Convert.ToBase64String(
                Encoding.GetEncoding("ISO-8859-1").GetBytes(user + ":" + password));
            List<string[]> rows = new List<string[]>();
            Action<string, string, string, string> get = delegate(string area, string service, string control, string action)
            {
                Dictionary<string, string> d = SoapAll(box, sidAuth, basic, action, null, service, control, false);
                if (d.Count == 0)
                {
                    rows.Add(new string[] { area, action, Lang.T("nicht lesbar", "not readable") });
                    return;
                }
                foreach (KeyValuePair<string, string> kv in d)
                {
                    string name = kv.Key.StartsWith("New") ? kv.Key.Substring(3) : kv.Key;
                    rows.Add(new string[] { area, name, kv.Value });
                }
            };
            get("WAN", "urn:dslforum-org:service:WANIPConnection:1", "wanipconnection1", "GetInfo");
            get("Traffic", "urn:dslforum-org:service:WANCommonInterfaceConfig:1", "wancommonifconfig1", "GetCommonLinkProperties");
            get("Traffic", "urn:dslforum-org:service:WANCommonInterfaceConfig:1", "wancommonifconfig1", "GetTotalBytesReceived");
            get("Traffic", "urn:dslforum-org:service:WANCommonInterfaceConfig:1", "wancommonifconfig1", "GetTotalBytesSent");
            get("Traffic", "urn:dslforum-org:service:WANCommonInterfaceConfig:1", "wancommonifconfig1", "GetTotalPacketsReceived");
            get("Traffic", "urn:dslforum-org:service:WANCommonInterfaceConfig:1", "wancommonifconfig1", "GetTotalPacketsSent");
            get("Gerät", "urn:dslforum-org:service:DeviceInfo:1", "deviceinfo", "GetInfo");
            get("Zeit", "urn:dslforum-org:service:Time:1", "time", "GetInfo");
            get("Heimnetz", "urn:dslforum-org:service:Hosts:1", "hosts", "GetHostNumberOfEntries");
            // Alle WLAN-Funkmodule der Box: GetInfo und zugeordnete Clients aufzaehlen
            Dictionary<string, Dictionary<string, string>> wlanByIp =
                new Dictionary<string, Dictionary<string, string>>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, Dictionary<string, string>> wlanByMac =
                new Dictionary<string, Dictionary<string, string>>(StringComparer.OrdinalIgnoreCase);
            string[] bandByInst = new string[5];
            Dictionary<string, Dictionary<string, string>> wlanConnByMac =
                new Dictionary<string, Dictionary<string, string>>(StringComparer.OrdinalIgnoreCase);
            for (int wi = 1; wi <= 4; wi++)
            {
                string svc = "urn:dslforum-org:service:WLANConfiguration:" + wi;
                string ctl = "wlanconfig" + wi;
                Dictionary<string, string> info = SoapAll(box, sidAuth, basic, "GetInfo", null, svc, ctl, false);
                if (info.Count == 0) continue;
                string band = WlanVal(info, "NewFrequencyBand", "NewX_AVM-DE_FrequencyBand");
                if (band == null)
                {
                    string ch = WlanVal(info, "NewChannel");
                    int chn;
                    if (ch != null && int.TryParse(ch, out chn))
                        band = chn >= 36 ? "5 GHz" : "2,4 GHz";
                    else
                        band = wi == 1 ? "2,4 GHz" : wi == 2 ? "5 GHz" : ("WLAN " + wi);
                }
                band = NormalizeBand(band);
                bandByInst[wi] = band;
                // Verbindung des aktuellen Clients dieses Funkmoduls (Band, Datenrate down/up)
                Dictionary<string, string> conn = SoapAll(box, sidAuth, basic,
                    "X_AVM-DE_GetWLANConnectionInfo", null, svc, ctl, false, 1500);
                if (conn.Count > 0)
                {
                    string cmac = WlanVal(conn, "NewAssociatedDeviceMACAddress");
                    if (!string.IsNullOrEmpty(cmac)) wlanConnByMac[cmac.ToUpperInvariant()] = conn;
                    string cband = NormalizeBand(WlanVal(conn, "NewX_AVM-DE_FrequencyBand"));
                    if (cband != null) bandByInst[wi] = cband;
                }
                foreach (KeyValuePair<string, string> kv in info)
                {
                    string name = kv.Key.StartsWith("New") ? kv.Key.Substring(3) : kv.Key;
                    rows.Add(new string[] { "WLAN" + wi, name, kv.Value });
                }
                Dictionary<string, string> tot = SoapAll(box, sidAuth, basic, "GetTotalAssociations", null, svc, ctl, false);
                int assoc = 0;
                string ac;
                if (tot.TryGetValue("NewTotalAssociations", out ac)) int.TryParse(ac, out assoc);
                for (int k = 0; k < assoc && k < 100; k++)
                {
                    Dictionary<string, string> d = SoapAll(box, sidAuth, basic, "X_AVM-DE_GetAssociatedDevice",
                        "<NewAssociatedDeviceIndex>" + k + "</NewAssociatedDeviceIndex>", svc, ctl, false);
                    if (d.Count == 0) continue;
                    d["_Band"] = band;
                    string aip = WlanVal(d, "NewAssociatedDeviceIPAddress");
                    string amac = WlanVal(d, "NewAssociatedDeviceMACAddress");
                    if (aip != null) wlanByIp[aip] = d;
                    if (amac != null) wlanByMac[amac.ToUpperInvariant()] = d;
                    StringBuilder ws = new StringBuilder();
                    ws.Append(Lang.T("Band", "Band")).Append(" ").Append(band);
                    string sp = WlanVal(d, "NewX_AVM-DE_Speed", "Speed");
                    if (sp != null) ws.Append(" · ").Append(Lang.T("Tempo", "Speed")).Append(" ").Append(sp).Append(" Mbit/s");
                    string sm = WlanSummary(d);
                    if (sm.Length > 0) ws.Append(" · ").Append(sm);
                    rows.Add(new string[] { "WLAN" + wi, aip ?? amac ?? ("Index " + k), ws.ToString() });
                }
            }
            // HostListe der Box (X_AVM-DE_GetHostListPath): Quelle der FB-Oberflaeche,
            // enthaelt auch inaktive Geraete und WLAN-Details (Band, Datenrate, Standard)
            Dictionary<string, Dictionary<string, string>> hostByIp =
                new Dictionary<string, Dictionary<string, string>>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, Dictionary<string, string>> hostByMac =
                new Dictionary<string, Dictionary<string, string>>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string> hl = SoapAll(box, sidAuth, basic, "X_AVM-DE_GetHostListPath", null,
                "urn:dslforum-org:service:Hosts:1", "hosts", false);
            string hlPath;
            if (hl.TryGetValue("NewX_AVM-DE_HostListPath", out hlPath) && !string.IsNullOrEmpty(hlPath))
            {
                try
                {
                    string xml = GetText(NormBoxUrl(box, hlPath), sid, 6000);
                    foreach (KeyValuePair<string, Dictionary<string, string>> entry in ParseHostList(xml))
                    {
                        Dictionary<string, string> f = entry.Value;
                        string hip = HostVal(f, "IPAddress");
                        string hmac = HostVal(f, "MACAddress");
                        if (!string.IsNullOrEmpty(hip)) hostByIp[hip] = f;
                        if (!string.IsNullOrEmpty(hmac)) hostByMac[hmac.ToUpperInvariant()] = f;
                        rows.Add(new string[] { "HostListe", entry.Key, string.Join(" · ",
                            f.Select(kv => StripNew(kv.Key) + "=" + kv.Value).ToArray()) });
                    }
                }
                catch { }
            }
            // Geräteliste der Box (Hosts:1) - aktiv zuerst
            List<string[]> devices = new List<string[]>();
            List<string> deviceIps = new List<string>();
            Dictionary<string, string> hn = SoapAll(box, sidAuth, basic, "GetHostNumberOfEntries", null,
                "urn:dslforum-org:service:Hosts:1", "hosts", false);
            string hc;
            int hostCount = 0;
            if (hn.TryGetValue("NewHostNumberOfEntries", out hc)) int.TryParse(hc, out hostCount);
            int wlanLookups = 0;
            for (int i = 0; i < hostCount && i < 200; i++)
            {
                Dictionary<string, string> dev = SoapAll(box, sidAuth, basic, "GetGenericHostEntry",
                    "<NewIndex>" + i + "</NewIndex>", "urn:dslforum-org:service:Hosts:1", "hosts", false);
                string ip, mac, host, active, iftype;
                dev.TryGetValue("NewIPAddress", out ip);
                dev.TryGetValue("NewMACAddress", out mac);
                dev.TryGetValue("NewHostName", out host);
                dev.TryGetValue("NewActive", out active);
                dev.TryGetValue("NewInterfaceType", out iftype);
                string name = !string.IsNullOrEmpty(host) ? host : (!string.IsNullOrEmpty(mac) ? mac : ip ?? i.ToString());
                if (!string.IsNullOrEmpty(ip)) deviceIps.Add(ip);
                // HostListe der Box zuerst: liefert InterfaceType (z. B. 802.11, Ethernet)
                Dictionary<string, string> hx = null;
                if (!string.IsNullOrEmpty(ip) && hostByIp.ContainsKey(ip)) hx = hostByIp[ip];
                else if (!string.IsNullOrEmpty(mac))
                {
                    Dictionary<string, string> hit;
                    if (hostByMac.TryGetValue(mac.ToUpperInvariant(), out hit)) hx = hit;
                }
                if (hx != null && string.IsNullOrEmpty(iftype)) iftype = HostVal(hx, "InterfaceType");
                string link = IsWlanLike(iftype) && !string.IsNullOrEmpty(iftype) ? "WLAN" : null;
                string band = null, speed = null, up = null, desc = null;
                // Verbindungsinfo des Funkmoduls: Band, Down- und Upstream (↓/↑)
                if (!string.IsNullOrEmpty(mac))
                {
                    Dictionary<string, string> wc;
                    if (wlanConnByMac.TryGetValue(mac.ToUpperInvariant(), out wc))
                    {
                        link = "WLAN";
                        band = NormalizeBand(WlanVal(wc, "NewX_AVM-DE_FrequencyBand"));
                        speed = WlanVal(wc, "NewX_AVM-DE_Speed");
                        up = WlanVal(wc, "NewX_AVM-DE_SpeedRX");
                        desc = WlanSummary(wc);
                    }
                }
                // Direkte Host-Details der Box (Quelle der FB-Oberflaeche: Port, Datenrate, Gast, Mesh)
                if (!string.IsNullOrEmpty(ip))
                {
                    Dictionary<string, string> hs = SoapAll(box, sidAuth, basic,
                        "X_AVM-DE_GetSpecificHostEntryByIP",
                        "<NewIPAddress>" + ip + "</NewIPAddress>",
                        "urn:dslforum-org:service:Hosts:1", "hosts", false, 2000);
                    if (hs.Count > 0)
                    {
                        string port = HostVal(hs, "X_AVM-DE_Port");
                        if (!string.IsNullOrEmpty(port))
                        {
                            if (port.IndexOf("WLAN", StringComparison.OrdinalIgnoreCase) >= 0) link = "WLAN";
                            else if (port.IndexOf("Ethernet", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                     port.IndexOf("LAN", StringComparison.OrdinalIgnoreCase) >= 0) link = "LAN";
                            if (band == null) band = BandFromPort(port);
                        }
                        if (speed == null) speed = HostVal(hs, "X_AVM-DE_Speed");
                        List<string> ed = new List<string>();
                        if (!string.IsNullOrEmpty(desc)) ed.Add(desc);
                        if (!string.IsNullOrEmpty(speed) && up == null && link == "WLAN")
                            ed.Add(Lang.T("Download", "Download") + " ↓ " + speed + " Mbit/s");
                        if (HostVal(hs, "X_AVM-DE_Guest") == "1") ed.Add(Lang.T("Gast", "Guest"));
                        string mesh = HostVal(hs, "X_AVM-DE_MeshStatus");
                        if (!string.IsNullOrEmpty(mesh) && mesh != "undefined") ed.Add("Mesh " + mesh);
                        if (HostVal(hs, "X_AVM-DE_TrafficPrioritizationActive") == "1")
                            ed.Add(Lang.T("Priorität", "Priority"));
                        if (ed.Count > 0) desc = string.Join(" · ", ed.ToArray());
                    }
                }
                Dictionary<string, string> wd = null;
                if (!string.IsNullOrEmpty(ip) && wlanByIp.ContainsKey(ip)) wd = wlanByIp[ip];
                else if (!string.IsNullOrEmpty(mac))
                {
                    Dictionary<string, string> hit;
                    if (wlanByMac.TryGetValue(mac.ToUpperInvariant(), out hit)) wd = hit;
                }
                if (wd != null && (speed == null || band == null))
                {
                    link = "WLAN";
                    if (band == null) band = WlanVal(wd, "_Band");
                    if (speed == null) speed = WlanVal(wd, "NewX_AVM-DE_Speed", "Speed");
                    if (desc == null) desc = WlanSummary(wd);
                }
                else if (active == "1" && wlanLookups < 25 && IsWlanLike(iftype) && (speed == null || band == null))
                {
                    wlanLookups++;
                    string fk = (ip ?? "") + "|" + (mac ?? "");
                    DateTime until;
                    bool skip = wlanFailUntil.TryGetValue(fk, out until) && DateTime.Now < until;
                    if (!skip)
                    {
                        int inst;
                        Dictionary<string, string> wi = WlanInfoOf(box, sidAuth, basic, ip, mac, out inst);
                        if (wi != null)
                        {
                            link = "WLAN";
                            if (speed == null) speed = WlanVal(wi, "NewX_AVM-DE_Speed", "Speed");
                            if (band == null) band = inst >= 1 && inst < bandByInst.Length ? bandByInst[inst] : null;
                            string ws = WlanSummary(wi);
                            if (ws.Length > 0) desc = desc == null ? ws : desc + " · " + ws;
                        }
                        else wlanFailUntil[fk] = DateTime.Now.AddMinutes(5);
                    }
                }
                if (hx != null)
                {
                    if (string.IsNullOrEmpty(band)) band = NormalizeBand(HostVal(hx, "FrequencyBand", "Band"));
                    if (string.IsNullOrEmpty(speed))
                        speed = HostVal(hx, "DatarateDown", "Speed", "Datarate", "MaxSpeed");
                    if (string.IsNullOrEmpty(desc)) desc = HostSummary(hx);
                }
                string line = (active == "1" ? Lang.T("aktiv", "active") : Lang.T("inaktiv", "inactive")) +
                    " · " + (ip ?? "-") + " · " + (mac ?? "-") + " · " + (link ?? iftype ?? "");
                if (!string.IsNullOrEmpty(speed))
                    line += " · " + (!string.IsNullOrEmpty(up) ? speed + " ↓ / " + up + " ↑ Mbit/s" : speed);
                if (!string.IsNullOrEmpty(band)) line += " · band=" + band;
                if (!string.IsNullOrEmpty(desc)) line += " · desc=" + desc.Replace(" · ", ", ");
                devices.Add(new string[] { "GERAETELISTE", name, line });
            }
            // Geraete, die nur in der HostListe stehen (z. B. inaktive Clients)
            foreach (KeyValuePair<string, Dictionary<string, string>> kv in hostByIp)
            {
                if (deviceIps.Contains(kv.Key)) continue;
                Dictionary<string, string> f = kv.Value;
                string hname = HostVal(f, "HostName") ?? kv.Key;
                string hmac = HostVal(f, "MACAddress") ?? "-";
                string hact = HostVal(f, "Active") == "1" ? Lang.T("aktiv", "active") : Lang.T("inaktiv", "inactive");
                string hitft = HostVal(f, "InterfaceType") ?? "";
                string hband = HostVal(f, "FrequencyBand", "Band");
                string hspeed = HostVal(f, "DatarateDown", "Speed", "Datarate", "MaxSpeed");
                string hdesc = HostSummary(f);
                string hlink = IsWlanLike(hitft) && !string.IsNullOrEmpty(hitft) ?
                    "WLAN" : (hband != null || hspeed != null || hdesc != null ? "WLAN" : hitft);
                string hline = hact + " · " + kv.Key + " · " + hmac + " · " + (hlink ?? "");
                if (!string.IsNullOrEmpty(hspeed)) hline += " · " + hspeed;
                if (!string.IsNullOrEmpty(hband)) hline += " · band=" + hband;
                if (!string.IsNullOrEmpty(hdesc)) hline += " · desc=" + hdesc.Replace(" · ", ", ");
                devices.Add(new string[] { "GERAETELISTE", hname, hline });
            }
            devices.Sort(delegate(string[] a, string[] b) { return string.Compare(a[2], b[2], StringComparison.OrdinalIgnoreCase); });
            // Kindersicherung / Sperren (X_AVM-DE_HostFilter:1)
            List<string[]> restrictions = new List<string[]>();
            string hf = "urn:dslforum-org:service:X_AVM-DE_HostFilter:1";
            Dictionary<string, string> profileNames = new Dictionary<string, string>();
            Dictionary<string, string> profiles = SoapAll(box, sidAuth, basic, "GetFilterProfiles", null, hf, "x_hostfilter", false);
            string plist;
            if (profiles.TryGetValue("NewFilterProfileList", out plist))
                foreach (Match pm in Regex.Matches(plist, "(?s)<ID>([^<]+)</ID>.*?<Name>([^<]+)</Name>"))
                    profileNames[pm.Groups[1].Value.Trim()] = pm.Groups[2].Value.Trim();
            foreach (string ipx in deviceIps)
            {
                Dictionary<string, string> h = SoapAll(box, sidAuth, basic, "GetHostEntryByIP",
                    "<NewIPv4Address>" + ipx + "</NewIPv4Address>", hf, "x_hostfilter", false);
                string hname, pid, wan;
                h.TryGetValue("NewHostName", out hname);
                h.TryGetValue("NewFilterProfileID", out pid);
                h.TryGetValue("NewWANAccess", out wan);
                if (string.IsNullOrEmpty(hname) && string.IsNullOrEmpty(wan)) continue;
                string pname;
                if (!profileNames.TryGetValue(pid ?? "", out pname)) pname = string.IsNullOrEmpty(pid) ? "-" : pid;
                restrictions.Add(new string[] { "SPERREN", !string.IsNullOrEmpty(hname) ? hname : ipx,
                    (wan == "1" ? Lang.T("WAN erlaubt", "WAN allowed") : Lang.T("WAN gesperrt", "WAN blocked")) +
                    " · " + Lang.T("Profil", "Profile") + " " + pname + " · " + ipx });
            }
            // Phase 1: Geraeteliste sofort anzeigen, Schalter erst danach laden
            PublishTr064(new List<string[]>(rows), restrictions, devices, false);
            // Alle lesbaren Schalter/Statuswerte der Box (Sicherheit, Fernzugriff, WLAN, WAN, ...)
            ReadTr064Switches(box, sidAuth, basic, rows);
            // Phase 2: vollstaendige Daten inkl. Schalter
            PublishTr064(rows, restrictions, devices, true);
        }

        private void PublishTr064(List<string[]> rows, List<string[]> restrictions, List<string[]> devices, bool done)
        {
            try
            {
                BeginInvoke(new Action(delegate
                {
                    tr064Rows.Clear();
                    tr064Rows.AddRange(rows);
                    tr064Rows.AddRange(restrictions);
                    tr064Rows.AddRange(devices);
                    if (!string.IsNullOrEmpty(boxUptimeValue))
                        tr064Rows.Add(new string[] { "Box", Lang.T("Gesamtlaufzeit", "Total uptime"), boxUptimeValue });
                    if (!string.IsNullOrEmpty(publicIp))
                        tr064Rows.Add(new string[] { "Box", Lang.T("WAN-IP", "WAN IP"), publicIp });
                    if (boxOnlineSince != DateTime.MinValue)
                        tr064Rows.Add(new string[] { "Box", Lang.T("Online seit", "Online since"),
                            boxOnlineSince.ToString("dd.MM.yyyy HH:mm", De) });
                    if (done) tr064Loading = false;
                    FillTr064View();
                }));
            }
            catch { }   // Fenster bereits geschlossen oder noch nicht bereit
        }

        // Nur echte oeffentliche IPv4 als "IP" im Titel zeigen (kein CGNAT/privat)
        private static bool IsPublicIPv4(string s)
        {
            IPAddress a;
            if (string.IsNullOrEmpty(s) || !IPAddress.TryParse(s, out a) ||
                a.AddressFamily != AddressFamily.InterNetwork) return false;
            if (Tools.IsPrivate(s) || s.StartsWith("100.64.") || s.StartsWith("169.254.") || s == "0.0.0.0") return false;
            byte[] b = a.GetAddressBytes();
            return b[0] != 0 && b[0] != 127;
        }

        private void WheelGrid(DataGridView grid, DarkScrollBar bar, MouseEventArgs e)
        {
            int step = e.Delta > 0 ? -3 : 3;
            int max = Math.Max(0, grid.Rows.Count - Math.Max(1, grid.DisplayedRowCount(true)));
            int cur = grid.FirstDisplayedScrollingRowIndex >= 0 ? grid.FirstDisplayedScrollingRowIndex : 0;
            int next = Math.Max(0, Math.Min(max, cur + step));
            try { grid.FirstDisplayedScrollingRowIndex = next; } catch { }
            syncingScroll = true;
            try { bar.Value = Math.Min(next, bar.Maximum); } catch { }
            syncingScroll = false;
        }

        private void SyncBar(DarkScrollBar bar, DataGridView grid)
        {
            if (syncingScroll) return;
            syncingScroll = true;
            try
            {
                int visible = Math.Max(1, grid.DisplayedRowCount(true));
                bar.Maximum = Math.Max(0, grid.Rows.Count - visible);
                bar.Visible = bar.Maximum > 0;
                if (grid.FirstDisplayedScrollingRowIndex >= 0)
                    bar.Value = Math.Min(grid.FirstDisplayedScrollingRowIndex, bar.Maximum);
            }
            catch { }
            syncingScroll = false;
        }

        private void UiTick(object sender, EventArgs e)
        {
            List<Flow> all = state.SnapshotAll();
            List<Flow> flows = flowSearch.Length > 0 ? all.OrderByDescending(f => f.Bytes).ToList() : state.Snapshot();
            long total = state.TotalPackets, bytes = state.TotalBytes;
            long now = Environment.TickCount;
            long dt = lastUiTicks > 0 ? (now - lastUiTicks) : 0;
            long delta = bytes - lastTotalBytes;
            lastTotalBytes = bytes;
            lastUiTicks = now;
            kPkt.Text = total.ToString("N0", De);
            kBytes.Text = Tools.FmtBytes(bytes);
            kFlows.Text = state.FlowCount.ToString("N0", De);
            kHosts.Text = state.HostCount().ToString("N0", De);
            kRate.Text = dt > 0 ? Tools.FmtBytes((long)(delta / (dt / 1000.0))) + "/s" : "–";

            timeChart.Data = state.SlotSnapshot();
            timeChart.Invalidate();
            // Prozentwerte ueber ALLE Verbindungen (nicht nur die 100 sichtbaren Zeilen)
            Dictionary<string, long> byProto = new Dictionary<string, long>();
            foreach (Flow f in all)
            {
                string pn = Tools.ProtoName(f.Proto, f.Sport, f.Dport);
                long n; byProto.TryGetValue(pn, out n); byProto[pn] = n + f.Packets;
            }
            protoChart.Data = byProto.Select(k => new KeyValuePair<string, int>(k.Key, (int)Math.Min(int.MaxValue, k.Value)))
                .OrderByDescending(k => k.Value).ToArray();
            protoChart.Invalidate();
            long ptot = 0;
            foreach (KeyValuePair<string, long> kv in byProto) ptot += kv.Value;
            for (int i = 0; i < PctNames.Length && pctLabels != null; i++)
            {
                long n; byProto.TryGetValue(PctNames[i], out n);
                pctLabels[i].Text = PctNames[i] + "  " + (ptot > 0 ? Math.Round(n * 100.0 / ptot) : 0) + "%";
            }

            long up = 0, down = 0;
            HashSet<string> dns = new HashSet<string>();
            foreach (Flow f in all)
            {
                bool srcLocal = Tools.IsPrivate(f.Src);
                bool dstLocal = Tools.IsPrivate(f.Dst);
                if (srcLocal && !dstLocal) up += f.Bytes;
                else if (!srcLocal && dstLocal) down += f.Bytes;
                if (f.Proto == 17 && f.Dport == 53)
                    dns.Add(f.Dst);
                // DoH/DoT-Hinweis: verschluesseltes DNS an einen externen Anbieter
                bool dot = f.Proto == 6 && f.Dport == 853;
                string cat2 = f.Info != null ? Tools.Category(f.Info) : null;
                if ((dot || cat2 == "DoH") && !Tools.IsPrivate(dot ? f.Dst : f.Src))
                {
                    string key = f.Src + "|" + (dot ? "DoT" : f.Info);
                    if (dnsNotice.Add(key))
                        AddIssue("Hinweis", (dot ? "DoT" : "DoH") + ": " + LabelOf(f.Src) +
                            " nutzt verschluesseltes DNS (" + (dot ? f.Dst + ":853" : f.Info) + ")");
                }
            }
            if (dnsLabel != null)
            {
                List<string> dl = dns.OrderBy(s => s).ToList();
                dnsLabel.Text = dl.Count == 0 ? "DNS-Server im Einsatz: –" :
                    "DNS-Server im Einsatz: " + string.Join(", ", dl.Take(4)) + (dl.Count > 4 ? ", …" : "");
            }
            if (dt > 0)
            {
                upRateText = Tools.FmtBytes((long)((up - lastUpBytes) / (dt / 1000.0))) + "/s";
                downRateText = Tools.FmtBytes((long)((down - lastDownBytes) / (dt / 1000.0))) + "/s";
            }
            lastUpBytes = up;
            lastDownBytes = down;
            kUp.Text = upRateText;
            kDown.Text = downRateText;
            UpdateTitle();

            CheckNewDevices(all);
            CheckMacChanges();
            state.CheckTcpIssues();
            QueueArp(all);
            QueueDns(all);
            if (geoEnabled) QueueGeo(all);
            // FB-Ereignisse etwa einmal pro Minute neu lesen (mit aktiver Sitzung)
            if (!string.IsNullOrEmpty(currentSid) && !connecting &&
                DateTime.Now.Subtract(lastBoxEventsFetch).TotalSeconds > 60)
            {
                lastBoxEventsFetch = DateTime.Now;
                string b = BoxBaseUrl(txtBox.Text), s = currentSid,
                       u = txtUser.Text.Trim(), pw = txtPw.Text;
                Thread bt = new Thread(new ThreadStart(delegate { LoadBoxEvents(b, s); }));
                bt.IsBackground = true;
                bt.Start();
                Thread trit = new Thread(new ThreadStart(delegate
                {
                    try { LoadTr064Info(b, s, u, pw); } catch { tr064Loading = false; }
                }));
                trit.IsBackground = true;
                trit.Start();
            }
            btnClearFilter.Text = flowFilter != null ? "Filter: " + LabelOf(flowFilter) + "  (klicken zum Aufheben)" : "Filter: alle";
            FillFlowGrid(flows);
            FillDeviceGrid(all);
            FillPayloadGrid(flows);
            SyncBar(flowBar, dgFlows);
            SyncBar(devBar, dgDevs);
        }

        private void FillPayloadGrid(List<Flow> flows)
        {
            int scroll = dgPayload.FirstDisplayedScrollingRowIndex;
            payloadSyncing = true;
            dgPayload.SuspendLayout();
            dgPayload.Rows.Clear();
            DataGridViewRow selected = null;
            string term = payloadSearch != null ? payloadSearch.Text.Trim() : "";
            if (payloadEnabled)
            {
                foreach (Flow f in flows)
                {
                    if (f.Payloads.Count == 0) continue;
                    if (flowFilter != null && f.Src != flowFilter) continue;
                    string baseKey = f.Src + "|" + f.Dst + "|" + f.Dport + "|" + f.Proto;
                    for (int pi = 0; pi < f.Payloads.Count; pi++)
                    {
                        string payload = f.Payloads[pi];
                        PayloadFacts pf = pi < f.Facts.Count ? f.Facts[pi] : null;
                        string key = baseKey + "#" + pi;
                        string preview = payload;
                        int nl = preview.IndexOf('\n');
                        if (nl >= 0) preview = preview.Substring(0, nl);
                        if (preview.Length > 110) preview = preview.Substring(0, 110) + " …";
                        string art = pf != null ? pf.Art : "";
                        string det = pf != null ? pf.Details : "";
                        string warn = pf != null ? pf.Warnungen : "";
                        string red = pf != null && pf.Redaktionen > 0 ? pf.Redaktionen.ToString() : "";
                        // Suche: Name, Ziel, Art, Details und Inhalt
                        if (term.Length > 0)
                        {
                            string hay = LabelOf(f.Src) + " " + f.Src + " " + LabelOf(f.Dst) + " " + f.Dst + " " +
                                         art + " " + det + " " + warn + " " + payload;
                            if (hay.IndexOf(term, StringComparison.OrdinalIgnoreCase) < 0) continue;
                        }
                        DataGridViewRow row = dgPayload.Rows[
                            dgPayload.Rows.Add(
                                f.Last > 0 ? Tools.TimeText(f.Last) : "-",
                                LabelOf(f.Src),
                                LabelOf(f.Dst) + ":" + f.Dport,
                                art, det, warn, red, preview)];
                        string extra = pf != null && pf.Extra.Count > 0 ? string.Join("\n", pf.Extra.ToArray()) : "";
                        row.Tag = new string[] { key, payload, art, det, warn, red, extra };
                        if (selected == null && key == selectedPayloadKey) selected = row;
                    }
                }
            }
            if (selected != null) selected.Selected = true;
            if (dgPayload.Rows.Count > 0 && scroll >= 0)
            {
                try { dgPayload.FirstDisplayedScrollingRowIndex = Math.Min(scroll, dgPayload.Rows.Count - 1); } catch { }
            }
            dgPayload.ResumeLayout();
            payloadSyncing = false;
        }

        private sealed class FlowRow
        {
            public Flow F;
            public string SrcIp, Src, Nach, Pn, Packets, Bytes, Last, Land;
        }

        private static int CompareFlowRow(FlowRow a, FlowRow b, int col)
        {
            switch (col)
            {
                case 0: return string.Compare(a.Src, b.Src, StringComparison.OrdinalIgnoreCase);
                case 1: return string.Compare(a.Nach, b.Nach, StringComparison.OrdinalIgnoreCase);
                case 2: return string.Compare(a.Pn, b.Pn, StringComparison.OrdinalIgnoreCase);
                case 3: return a.F.Packets.CompareTo(b.F.Packets);
                case 4: return a.F.Bytes.CompareTo(b.F.Bytes);
                case 5: return a.F.Last.CompareTo(b.F.Last);
                case 6: return string.Compare(a.Land, b.Land, StringComparison.OrdinalIgnoreCase);
                default: return 0;
            }
        }

        private void FillFlowGrid(List<Flow> flows)
        {
            // Auswahl + Scrollposition merken (ohne CurrentCell bleibt die Ansicht ruhig)
            string selIp = null; int selCol = 1; int scrollTop = -1;
            if (dgFlows.FirstDisplayedScrollingRowIndex >= 0) scrollTop = dgFlows.FirstDisplayedScrollingRowIndex;
            if (dgFlows.CurrentCell != null)
            {
                selIp = ExtractIp(dgFlows.Rows[dgFlows.CurrentCell.RowIndex].Cells[0].Value as string);
                selCol = Math.Max(1, dgFlows.CurrentCell.ColumnIndex);
            }
            List<FlowRow> rows = new List<FlowRow>();
            foreach (Flow f in flows)
            {
                if (flowFilter != null && f.Src != flowFilter) continue;
                string src = LabelOf(f.Src);
                string dst = LabelOf(f.Dst);
                string pn = Tools.ProtoName(f.Proto, 0, f.Dport);
                string cat = f.Info != null ? Tools.Category(f.Info) : null;
                string code;
                string land = "";
                if (geoCache.TryGetValue(f.Dst, out code) && !string.IsNullOrEmpty(code)) land = code;
                string dnsSrv = "";
                if (pn == "DNS")
                {
                    string srv = f.Dport == 53 ? f.Dst : f.Src;
                    dnsSrv = "  [DNS-Server " + srv + "]";
                }
                string text = src + " " + dst + " " + pn + " " + f.Src + " " + f.Dst + " " +
                              (f.Info ?? "") + " " + (cat ?? "") + " " + land;
                if (flowSearch.Length > 0 && text.IndexOf(flowSearch, StringComparison.OrdinalIgnoreCase) < 0) continue;
                rows.Add(new FlowRow
                {
                    F = f, SrcIp = f.Src, Src = src, Pn = pn, Land = land,
                    Nach = (cat != null ? "[" + cat + "] " : "") +
                           (f.Info != null ? f.Info + "  " : "") + dst + ":" + f.Dport + dnsSrv,
                    Packets = f.Packets.ToString("N0", De),
                    Bytes = Tools.FmtBytes(f.Bytes),
                    Last = f.Last > 0 ? Tools.TimeText(f.Last) : "-"
                });
            }
            // Sortierung halten - sonst springt die Liste bei jedem Refresh zurueck
            if (flowSortCol >= 0 && rows.Count > 1)
            {
                int col = flowSortCol; bool asc = flowSortAsc;
                rows.Sort(delegate(FlowRow a, FlowRow b)
                {
                    int c = CompareFlowRow(a, b, col);
                    return asc ? c : -c;
                });
            }
            dgFlows.SuspendLayout();
            dgFlows.Rows.Clear();
            DataGridViewRow selRow = null;
            foreach (FlowRow r in rows)
            {
                int row = dgFlows.Rows.Add(r.Src, r.Nach, r.Pn, r.Packets, r.Bytes, r.Last, r.Land);
                dgFlows.Rows[row].Cells[2].Style.ForeColor = Theme.ProtoColor(r.Pn);
                if (selIp != null && selRow == null && r.SrcIp == selIp) selRow = dgFlows.Rows[row];
            }
            if (dgFlows.Rows.Count > 0 && scrollTop >= 0)
            {
                int top = Math.Min(scrollTop, dgFlows.Rows.Count - 1);
                try { dgFlows.FirstDisplayedScrollingRowIndex = top; } catch { }
            }
            if (selRow != null && selCol < dgFlows.ColumnCount)
                selRow.Cells[selCol].Selected = true;   // markieren OHNE zu scrollen
            dgFlows.ResumeLayout();
        }

        private string LabelPlain(string ip)
        {
            string n = state.NameOf(ip);
            if (n == null) n = state.DnsNameOf(ip);
            return n != null ? n + " (" + ip + ")" : ip;
        }

        private string VendorOf(string ip)
        {
            // Der Geraetename nennt die Marke zuverlaessiger als die MAC (oft nur ein WLAN-Chip)
            string named = state.NameOf(ip) != null ? Tools.VendorFromName(state.NameOf(ip)) : null;
            if (named != null) return named;
            string mac = state.MacOf(ip);
            if (Tools.IsRandomMac(mac)) return "Zufalls-MAC";
            return Tools.Vendor(mac);
        }

        private string LabelOf(string ip)
        {
            string vend = vendorEnabled ? VendorOf(ip) : null;
            if (vend == null) return LabelPlain(ip);
            string n = state.NameOf(ip) ?? state.DnsNameOf(ip);
            return (n != null ? n + " · " + vend : vend) + " (" + ip + ")";
        }

        private void FillDeviceGrid(List<Flow> flows)
        {
            Dictionary<string, DevAgg> per = new Dictionary<string, DevAgg>();
            foreach (Flow f in flows)
            {
                if (!Tools.IsPrivate(f.Src) || Tools.IsBroadcast(f.Dst)) continue;
                DevAgg a;
                if (!per.TryGetValue(f.Src, out a))
                {
                    a = new DevAgg { Ip = f.Src, Name = LabelPlain(f.Src) };
                    per[f.Src] = a;
                }
                a.Bytes += f.Bytes;
                a.Packets += f.Packets;
                string cat = f.Info != null ? Tools.Category(f.Info) : null;
                string d = (cat != null ? "[" + cat + "] " : "") +
                           (f.Info != null ? f.Info : LabelOf(f.Dst)) + ":" + f.Dport;
                long v;
                a.Dests.TryGetValue(d, out v);
                a.Dests[d] = v + f.Bytes;
            }
            // Scrollposition und Geräteauswahl merken - die Box darf nicht nach oben hüpfen
            string selDev = null; int scrollTop = -1;
            if (dgDevs.FirstDisplayedScrollingRowIndex >= 0) scrollTop = dgDevs.FirstDisplayedScrollingRowIndex;
            if (dgDevs.SelectedRows.Count > 0)
                selDev = ExtractIp(dgDevs.SelectedRows[0].Cells[0].Value as string);
            dgDevs.SuspendLayout();
            dgDevs.Rows.Clear();
            DataGridViewRow selRow = null;
            List<DevAgg> devs = new List<DevAgg>(per.Values);
            if (devSortCol >= 0)
            {
                int col = devSortCol; bool asc = devSortAsc;
                devs.Sort(delegate(DevAgg a, DevAgg b)
                {
                    int c;
                    if (col == 0) c = string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase);
                    else if (col == 1)
                        c = string.Compare(VendorOf(a.Ip) ?? "", VendorOf(b.Ip) ?? "", StringComparison.OrdinalIgnoreCase);
                    else if (col == 2)
                        c = string.Compare(Tools.OsGuess(state.FactsOf(a.Ip)) ?? "",
                                           Tools.OsGuess(state.FactsOf(b.Ip)) ?? "", StringComparison.OrdinalIgnoreCase);
                    else c = a.Bytes.CompareTo(b.Bytes);
                    return asc ? c : -c;
                });
            }
            else devs.Sort(delegate(DevAgg a, DevAgg b) { return b.Bytes.CompareTo(a.Bytes); });
            foreach (DevAgg a in devs)
            {
                string vend = vendorEnabled ? (VendorOf(a.Ip) ?? "–") : "–";
                string os = Tools.OsGuess(state.FactsOf(a.Ip)) ?? "–";
                int row = dgDevs.Rows.Add(a.Name, vend, os, a.Packets.ToString("N0", De));
                if (ownIps.Contains(a.Ip))
                {
                    string label = a.Name;
                    int k = label.LastIndexOf('(');
                    if (k > 0 && label.EndsWith(")"))
                        label = label.Substring(0, k).TrimEnd() + " · " +
                                Lang.T("dieser Rechner", "this computer") + " " + label.Substring(k);
                    else
                        label = Lang.T("Dieser Rechner", "This computer") + " (" + a.Ip + ")";
                    dgDevs.Rows[row].Cells[0].Value = label;
                    Color bg = Theme.Light ? Color.FromArgb(219, 234, 254) : Color.FromArgb(30, 58, 95);
                    foreach (DataGridViewCell c in dgDevs.Rows[row].Cells)
                    {
                        c.Style.BackColor = bg;
                        c.Style.ForeColor = Theme.TextColor;
                        c.Style.Font = new Font("Segoe UI", 9, FontStyle.Bold);
                    }
                }
                if (selDev != null && selRow == null && a.Ip == selDev) selRow = dgDevs.Rows[row];
            }
            if (dgDevs.Rows.Count > 0 && scrollTop >= 0)
            {
                int top = Math.Min(scrollTop, dgDevs.Rows.Count - 1);
                try { dgDevs.FirstDisplayedScrollingRowIndex = top; } catch { }
            }
            if (selRow != null) selRow.Selected = true;   // markieren OHNE zu scrollen
            dgDevs.ResumeLayout();
        }

        private sealed class DevAgg
        {
            public string Ip, Name;
            public long Bytes, Packets;
            public readonly Dictionary<string, long> Dests = new Dictionary<string, long>();
        }

        private void Log(string text)
        {
            string line = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", De) + "  " + text;
            try { File.AppendAllText(logPath, line + Environment.NewLine); } catch { }
            string art = null;
            if (text.StartsWith("FEHLER") || text.StartsWith("Fehler:") || text.Contains("Exception") || text.Contains("StackOverflow"))
                art = "Fehler";
            else if (text.StartsWith("Hinweis:") || text.Contains("nicht verfügbar") || text.Contains("keine Zuordnung") ||
                     text.Contains("ohne Antwort") || text.Contains("gesperrt") || text.Contains("Stream-Ende") ||
                     text.Contains("Timeout") || text.Contains("Kein pcap-Stream"))
                art = "Warnung";
            if (art != null) AddIssue(art, text);
            try
            {
                if (txtLog.InvokeRequired) txtLog.BeginInvoke(new Action<string>(AppendLog), line);
                else AppendLog(line);
                if (!connecting) Status(text);
            }
            catch { }
        }

        private void AddIssue(string art, string text)
        {
            issues.Add(new string[] { DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss", De), art, text });
            // Keine automatische Löschung: alle Meldungen dieser Sitzung bleiben erhalten
            try { BeginInvoke(new Action(delegate { FillIssuesGrid(); ShowIssueBalloon(art, text); })); } catch { }
        }

        // Windows-Benachrichtigung (Sprechblase/Toast) fuer neue Probleme, gedrosselt auf eine Meldung je 2,5 s
        private void ShowIssueBalloon(string art, string text)
        {
            if (!notifyEnabled || trayIcon == null || !trayIcon.Visible) return;
            DateTime now = DateTime.Now;
            if ((now - lastBalloon).TotalMilliseconds < 2500) { heldIssues++; return; }
            lastBalloon = now;
            string extra = heldIssues > 0 ? " (+" + heldIssues + " " + Lang.T("weitere", "more") + ")" : "";
            heldIssues = 0;
            if (text.Length > 240) text = text.Substring(0, 240) + "…";
            trayIcon.BalloonTipTitle = "FBLM · " + Lang.Art(art) + extra;
            trayIcon.BalloonTipText = text;
            trayIcon.BalloonTipIcon = art == "Fehler" ? ToolTipIcon.Error
                                    : art == "Warnung" ? ToolTipIcon.Warning : ToolTipIcon.Info;
            try { trayIcon.ShowBalloonTip(6000); } catch { }
        }

        // Klick auf Tray-Symbol oder Benachrichtigung: Fenster holen und zur Probleme-Registerkarte springen
        private void ShowFromTray()
        {
            if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
            Show();
            Activate();
            if (issuesTab != null) OpenAnalyse(0);
        }

        // Mitschnitt-Seite der Box im Browser: mit der aktiven SID ist man dort schon angemeldet
        private string BoxCaptureUrl(int mode)
        {
            string box = txtBox.Text.Trim().TrimEnd('/');
            if (box.Length == 0) box = "http://192.168.1.1";
            if (!box.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
                !box.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) box = "http://" + box;
            // Der eingebettete IE-Browser loest .local nicht auf -> private IPv4 verwenden
            try
            {
                Uri bu = new Uri(box);
                IPAddress bip;
                if (!IPAddress.TryParse(bu.Host, out bip))
                {
                    IPAddress v4 = Dns.GetHostAddresses(bu.Host).FirstOrDefault(a =>
                        a.AddressFamily == AddressFamily.InterNetwork && Tools.IsPrivate(a.ToString()));
                    if (v4 != null) box = bu.Scheme + "://" + v4;
                }
            }
            catch { }
            string q = string.IsNullOrEmpty(currentSid) ? "" : "sid=" + Uri.EscapeDataString(currentSid);
            // /html/capture.html ist auf aktueller FRITZ!OS nur ein Shim auf /?lp=cap
            if (mode == 0) return box + "/?lp=cap" + (q.Length == 0 ? "" : "&" + q);
            if (mode == 1) return box + "/capture.lua" + (q.Length == 0 ? "" : "?" + q);
            return box + "/html/capture.html" + (q.Length == 0 ? "" : "?" + q);
        }

        private void OpenBoxCapture(int mode)
        {
            string url = BoxCaptureUrl(mode);
            try
            {
                System.Diagnostics.Process.Start(url);
                Status(Lang.T("Mitschnitt-Seite der Box im Browser geöffnet", "Opened the box's capture page in the browser"));
            }
            catch (Exception ex)
            {
                AddIssue("Fehler", Lang.T("Browser konnte nicht gestartet werden: ", "Could not start browser: ") + ex.Message);
            }
        }

        // Eigenes maximiertes FB-Fenster: Ereignisse, TR-064 und Mitschnitt-Button
        private void ShowFbWindow(int page)
        {
            if (fbForm != null && !fbForm.IsDisposed)
            {
                if (page >= 0) ShowFbPage(page);
                fbForm.Show();
                fbForm.Activate();
                return;
            }
            Form f = new Form();
            fbForm = f;
            f.Text = Lang.T("FB - Ereignisse und TR-064", "FB - events and TR-064");
            f.Icon = Icon;
            f.BackColor = Theme.Bg;
            f.ForeColor = Theme.TextColor;
            f.StartPosition = FormStartPosition.CenterParent;
            f.WindowState = FormWindowState.Maximized;
            f.MinimumSize = new Size(700, 500);

            Panel pages = new Panel { Dock = DockStyle.Fill, BackColor = Theme.Bg };
            fbPages = pages;
            if (boxEventsTab != null) { boxEventsTab.Dock = DockStyle.Fill; pages.Controls.Add(boxEventsTab); }
            if (tr064Tab != null) { tr064Tab.Dock = DockStyle.Fill; pages.Controls.Add(tr064Tab); }

            Panel nav = new Panel { Dock = DockStyle.Top, Height = 36, BackColor = Theme.Bg };
            ToolTip fbNavTip = new ToolTip();
            fbNav = new Button[3];
            string[] navDe = { "FB-Ereignisse", "TR-064", "Mitschnitt" },
                     navEn = { "Box events", "TR-064", "Capture" };
            for (int i = 0; i < fbNav.Length; i++)
            {
                Button nb = new Button { Text = Lang.T(navDe[i], navEn[i]), FlatStyle = FlatStyle.Flat,
                    Width = 160, Height = 30, Location = new Point(6 + i * 166, 2),
                    BackColor = Theme.Bg, ForeColor = Theme.TextColor, Font = new Font("Segoe UI", 9, FontStyle.Bold) };
                int idx = i;
                nb.Click += delegate
                {
                    if (idx == 2) OpenBoxCapture(0);   // Mitschnitt immer im externen Browser
                    else ShowFbPage(idx);
                };
                if (i == 2) SetTip(fbNavTip, nb, "Mitschnittseite der Box im Browser öffnen.",
                                                "Open the box capture page in the browser.");
                fbNav[i] = nb;
                nav.Controls.Add(nb);
            }
            f.Controls.Add(pages);
            f.Controls.Add(nav);
            f.Load += delegate { Theme.ApplyWindow(f); };
            f.FormClosing += delegate(object s, FormClosingEventArgs ev)
            {
                if (ev.CloseReason == CloseReason.UserClosing) { ev.Cancel = true; f.Hide(); }
            };
            ShowFbPage(page >= 0 ? page : fbPage);
            f.Show();
        }

        private void ShowFbPage(int idx)
        {
            if (idx > 1) idx = fbPage;   // Mitschnitt ist eine Aktion, keine Seite
            fbPage = idx;
            if (boxEventsTab != null) boxEventsTab.Visible = idx == 0;
            if (tr064Tab != null) tr064Tab.Visible = idx == 1;
            if (fbNav != null)
                for (int i = 0; i < fbNav.Length; i++)
                {
                    fbNav[i].BackColor = i == idx ? Theme.SelBg : Theme.Bg;
                    fbNav[i].ForeColor = i == idx ? Theme.SelFg : Theme.TextColor;
                }
            if (idx == 0) FillBoxEventsGrid();
            if (idx == 1) FillTr064View();
        }

        private void ShowEmbeddedCapture()
        {
            OpenBoxCapture(0);
        }

        private string[] CurrentIssue()
        {
            if (dgIssues == null || dgIssues.CurrentRow == null) return null;
            return dgIssues.CurrentRow.Tag as string[];
        }

        private static string FindIpInText(string text)
        {
            Match m = Regex.Match(text ?? "", @"\b\d{1,3}(\.\d{1,3}){3}\b");
            return m.Success ? m.Value : null;
        }

        private string CurrentIssueIp()
        {
            string[] it = CurrentIssue();
            return it == null ? null : FindIpInText(it[2]);
        }

        // Kontext zu einer Meldung: Geraet, Fakten, passende Verbindungen, Log-Auszug
        private void ShowIssueDetails()
        {
            if (issueDetail == null) return;
            string[] it = CurrentIssue();
            if (it == null)
            {
                issueDetail.Text = Lang.T("Keine Meldung ausgewählt.", "No issue selected.");
                return;
            }
            StringBuilder sb = new StringBuilder();
            sb.AppendLine(it[0] + "  ·  " + Lang.Art(it[1]));
            sb.AppendLine(it[2]);
            string ip = FindIpInText(it[2]);
            if (ip != null)
            {
                sb.AppendLine();
                sb.AppendLine(Lang.T("Gerät:", "Device:") + " " + LabelOf(ip));
                DevFacts df = state.FactsOf(ip);
                if (df != null)
                {
                    if (df.Hostname != null) sb.AppendLine("  Hostname: " + df.Hostname);
                    if (df.DhcpVendor != null) sb.AppendLine("  DHCP: " + df.DhcpVendor);
                    if (df.MdnsHint != null) sb.AppendLine("  mDNS: " + df.MdnsHint);
                    if (df.SsdpHint != null) sb.AppendLine("  SSDP: " + df.SsdpHint);
                    if (df.TlsInfo != null) sb.AppendLine("  TLS: " + df.TlsInfo);
                    if (df.Ja3 != null) sb.AppendLine("  JA3: " + df.Ja3);
                }
                List<Flow> rel = state.SnapshotAll().Where(f => f.Src == ip || f.Dst == ip)
                    .OrderByDescending(f => f.Bytes).Take(8).ToList();
                if (rel.Count > 0)
                {
                    sb.AppendLine();
                    sb.AppendLine(Lang.T("Verbindungen dazu:", "Related connections:"));
                    foreach (Flow f in rel)
                        sb.AppendLine("  " + LabelOf(f.Src) + " -> " + LabelOf(f.Dst) + ":" + f.Dport +
                                      "  [" + Tools.ProtoName(f.Proto, f.Sport, f.Dport) + "]  " + f.Packets + " Pkt");
                }
            }
            string msg = it[2];
            if (msg.Length > 8 && txtLog != null)
            {
                string[] lines = txtLog.Text.Split(new string[] { Environment.NewLine }, StringSplitOptions.None);
                for (int i = 0; i < lines.Length; i++)
                {
                    if (!lines[i].Contains(msg)) continue;
                    sb.AppendLine();
                    sb.AppendLine(Lang.T("Log-Auszug:", "Log excerpt:"));
                    for (int j = Math.Max(0, i - 2); j <= Math.Min(lines.Length - 1, i + 2); j++)
                        sb.AppendLine("  " + lines[j]);
                    break;
                }
            }
            issueDetail.Text = sb.ToString();
            issueDetail.SelectionStart = 0;
            issueDetail.ScrollToCaret();
        }

        // 1=Gerät filtern, 2=Profil, 3=Log, 4=Kopieren, 5=Logdatei
        private void IssueAction(int action)
        {
            string[] it = CurrentIssue();
            if (it == null) return;
            string ip = FindIpInText(it[2]);
            if (action == 1 && ip != null)
            {
                flowFilter = (flowFilter == ip) ? null : ip;
                UiTick(this, EventArgs.Empty);
            }
            else if (action == 2 && ip != null) ShowProfile(ip);
            else if (action == 3)
            {
                if (logTab != null && mainTabs != null) mainTabs.SelectedTab = logTab;
                string msg = it[2];
                if (txtLog != null && msg.Length > 8)
                {
                    int at = txtLog.Text.IndexOf(msg, StringComparison.Ordinal);
                    if (at >= 0)
                    {
                        txtLog.Focus();
                        txtLog.Select(at, msg.Length);
                        txtLog.ScrollToCaret();
                    }
                }
            }
            else if (action == 4)
            {
                try { Clipboard.SetText(it[0] + " " + Lang.Art(it[1]) + " · " + it[2]); } catch { }
            }
            else if (action == 5)
            {
                try { System.Diagnostics.Process.Start("notepad.exe", "\"" + logPath + "\""); }
                catch (Exception ex) { AddIssue("Fehler", Lang.T("Logdatei konnte nicht geöffnet werden: ", "Could not open log file: ") + ex.Message); }
            }
        }

        private void FillIssuesGrid()
        {
            if (dgIssues == null) return;
            dgIssues.SuspendLayout();
            dgIssues.Rows.Clear();
            string term = issueSearch != null ? issueSearch.Text.Trim() : "";
            int shown = 0;
            for (int i = issues.Count - 1; i >= 0; i--)
            {
                string[] it = issues[i];
                if (term.Length > 0)
                {
                    string hay = it[0] + " " + Lang.Art(it[1]) + " " + it[1] + " " + it[2];
                    if (hay.IndexOf(term, StringComparison.OrdinalIgnoreCase) < 0) continue;
                }
                int row = dgIssues.Rows.Add(it[0], Lang.Art(it[1]), it[2]);
                dgIssues.Rows[row].Tag = it;
                dgIssues.Rows[row].Cells[1].Style.ForeColor = it[1] == "Fehler"
                    ? Color.FromArgb(229, 72, 77) : Color.FromArgb(210, 153, 34);
                shown++;
            }
            if (shown == 0)
                dgIssues.Rows.Add("-", Lang.T(term.Length > 0 ? "Kein Treffer" : "OK", term.Length > 0 ? "No match" : "OK"),
                    Lang.T(term.Length > 0 ? "Keine passende Meldung" : "Keine Probleme erkannt",
                           term.Length > 0 ? "No matching message" : "No issues detected"));
            dgIssues.ResumeLayout();
        }

        private void FillBoxEventsGrid()
        {
            if (dgBoxEvents == null) return;
            dgBoxEvents.SuspendLayout();
            dgBoxEvents.Rows.Clear();
            string term = boxEventSearch != null ? boxEventSearch.Text.Trim() : "";
            int shown = 0;
            foreach (string[] ev in boxEvents)
            {
                if (term.Length > 0 && (ev[0] + " " + ev[1] + " " + ev[2]).IndexOf(term, StringComparison.OrdinalIgnoreCase) < 0)
                    continue;
                int row = dgBoxEvents.Rows.Add(ev[0], ev[1], ev[2]);
                dgBoxEvents.Rows[row].Tag = ev;
                shown++;
            }
            if (shown == 0)
                dgBoxEvents.Rows.Add("-", "-", Lang.T(
                    term.Length > 0 ? "Keine passenden FB-Ereignisse" : "Keine FB-Ereignisse gelesen - nach dem Verbinden verfügbar",
                    term.Length > 0 ? "No matching box events" : "No box events read - available after connecting"));
            dgBoxEvents.ResumeLayout();
        }

        // IP numerisch vergleichen: 192.168.1.10 kommt vor 192.168.1.9 und .11
        private static int CompareIp(string x, string y)
        {
            string[] a = (x ?? "").Split('.');
            string[] b = (y ?? "").Split('.');
            int n = Math.Min(a.Length, b.Length);
            for (int i = 0; i < n; i++)
            {
                int ai, bi;
                if (int.TryParse(a[i], out ai) && int.TryParse(b[i], out bi))
                {
                    int r = ai.CompareTo(bi);
                    if (r != 0) return r;
                }
                else
                {
                    int r = string.Compare(a[i], b[i], StringComparison.OrdinalIgnoreCase);
                    if (r != 0) return r;
                }
            }
            return a.Length.CompareTo(b.Length);
        }

        // Gerätedaten aus GERAETELISTE + SPERREN: Name, IP, MAC, Profil, WAN, Anbindung, Tempo
        private static string[] DeviceFields(string[] r, Dictionary<string, string> blocks)
        {
            string[] parts = (r[2] ?? "").Split(new string[] { " · " }, StringSplitOptions.None);
            string ip = parts.Length > 1 ? parts[1] : FindIpInText(r[2]);
            string mac = parts.Length > 2 ? parts[2] : "-";
            string block;
            if (!blocks.TryGetValue(r[1], out block) && ip != null)
                foreach (KeyValuePair<string, string> kv in blocks)
                    if (FindIpInText(kv.Value) == ip || kv.Key == ip) { block = kv.Value; break; }
            string profil = "-", wan = "-";
            if (block != null)
                foreach (string p in block.Split(new string[] { " · " }, StringSplitOptions.None))
                {
                    if (p.StartsWith("WAN ")) wan = p.Substring(4);
                    else if (p.StartsWith("Profil ")) profil = p.Substring(7);
                    else if (p.StartsWith("Profile ")) profil = p.Substring(8);
                }
            string active = parts.Length > 0 ? parts[0] : "";
            string link = parts.Length > 3 ? parts[3] ?? "" : "";
            if (IsWlanLike(link)) link = "WLAN";
            else if (link.IndexOf("Ethernet", StringComparison.OrdinalIgnoreCase) >= 0 ||
                     link.IndexOf("LAN", StringComparison.OrdinalIgnoreCase) >= 0) link = "LAN";
            else if (link.Length == 0) link = "-";
            string speed = parts.Length > 4 ? (parts[4] ?? "").Trim() : "";
            if (speed.Length > 0 && speed.IndexOf("Mbit", StringComparison.OrdinalIgnoreCase) < 0)
                speed += " Mbit/s";
            if (speed.Length == 0) speed = "-";
            string band = "-", desc = "-";
            for (int i = 5; i < parts.Length; i++)
            {
                string p = parts[i] ?? "";
                if (p.StartsWith("band=")) band = p.Substring(5);
                else if (p.StartsWith("desc=")) desc = p.Substring(5);
            }
            return new string[] { r[1] + (active.Length > 0 ? " (" + active + ")" : ""),
                ip ?? "-", mac, profil, wan, link, band, speed, desc };
        }

        private void FillTr064View()
        {
            if (tr064View == null) return;
            string term = tr064Search != null ? tr064Search.Text.Trim() : "";
            StringBuilder outText = new StringBuilder();

            // Geräteliste als echte Tabelle - Spalten nebeneinander, Werte ungekuerzt
            Dictionary<string, string> blocks = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (string[] r in tr064Rows)
                if (r[0] == "SPERREN") blocks[r[1]] = r[2];
            if (dgTr064Devices != null)
            {
                List<string[]> deviceRows = new List<string[]>();
                foreach (string[] r in tr064Rows)
                {
                    if (r[0] != "GERAETELISTE") continue;
                    string[] v = DeviceFields(r, blocks);
                    if (term.Length > 0 && string.Join(" ", v).IndexOf(term, StringComparison.OrdinalIgnoreCase) < 0) continue;
                    deviceRows.Add(v);
                }
                if (tr064SortCol >= 0 && tr064SortCol < dgTr064Devices.Columns.Count && deviceRows.Count > 1)
                {
                    int col = tr064SortCol;
                    bool desc = tr064SortDir == SortOrder.Descending;
                    deviceRows.Sort(delegate(string[] a, string[] b)
                    {
                        int r = col == 1 ? CompareIp(a[1], b[1]) :
                            string.Compare(a[col] ?? "", b[col] ?? "", StringComparison.OrdinalIgnoreCase);
                        return desc ? -r : r;
                    });
                }
                dgTr064Devices.SuspendLayout();
                dgTr064Devices.Rows.Clear();
                foreach (string[] v in deviceRows) dgTr064Devices.Rows.Add(v);
                for (int i = 0; i < dgTr064Devices.Columns.Count; i++)
                    dgTr064Devices.Columns[i].HeaderCell.SortGlyphDirection = i == tr064SortCol
                        ? (tr064SortDir == SortOrder.Ascending ? SortOrder.Ascending : SortOrder.Descending)
                        : SortOrder.None;
                dgTr064Devices.ResumeLayout();
            }

            // übrige Abschnitte
            StringBuilder block = new StringBuilder();
            string area = null;
            foreach (string[] r in tr064Rows)
            {
                if (r[0] == "GERAETELISTE" || r[0] == "SPERREN") continue;
                if (term.Length > 0 && (r[0] + " " + r[1] + " " + r[2]).IndexOf(term, StringComparison.OrdinalIgnoreCase) < 0)
                    continue;
                if (r[0] != area)
                {
                    if (block.Length > 0)
                    {
                        if (outText.Length > 0) outText.AppendLine();
                        outText.Append(block.ToString().TrimEnd());
                        block.Clear();
                    }
                    area = r[0];
                    block.AppendLine(area.ToUpperInvariant());
                    block.AppendLine(new string('─', 46));
                }
                string name = r[1].Length > 60 ? r[1].Substring(0, 60) : r[1];
                block.Append("  ").Append(name.PadRight(62)).Append(" : ").AppendLine(r[2]);
            }
            if (block.Length > 0)
            {
                if (outText.Length > 0) outText.AppendLine();
                outText.Append(block.ToString().TrimEnd());
            }
            if (tr064Loading && tr064Rows.Count == 0)
            {
                if (dgTr064Devices != null)
                {
                    dgTr064Devices.SuspendLayout();
                    dgTr064Devices.Rows.Clear();
                    dgTr064Devices.Rows.Add(Lang.T("Bitte warten – Geräteliste wird gelesen …",
                                                   "Please wait – reading device list …"), "-", "-", "-", "-", "-", "-", "-", "-");
                    dgTr064Devices.ResumeLayout();
                }
                outText.Append(Lang.T("Bitte warten – TR-064-Daten werden von der Box gelesen …",
                                      "Please wait – reading TR-064 data from the box …"));
            }
            else if (outText.Length == 0 && (dgTr064Devices == null || dgTr064Devices.Rows.Count == 0))
                outText.Append(Lang.T(term.Length > 0 ? "Keine passenden TR-064-Werte" : "Keine TR-064-Werte gelesen - nach dem Verbinden verfügbar",
                                      term.Length > 0 ? "No matching TR-064 values" : "No TR-064 values read - available after connecting"));
            if (tr064View.Text != outText.ToString()) tr064View.Text = outText.ToString();
        }

        private void AppendLog(string line)
        {
            txtLog.AppendText(line + Environment.NewLine);
            txtLog.SelectionStart = txtLog.TextLength;
            txtLog.ScrollToCaret();
        }

        private void Status(string text)
        {
            try
            {
                if (InvokeRequired) BeginInvoke(new Action<string>(SetStatus), text);
                else SetStatus(text);
            }
            catch { }
        }

        private void SetStatus(string text)
        {
            if (statusTip != null) statusTip.SetToolTip(statusLabel, text);
            string shown = text.Length > 92 ? text.Substring(0, 89) + "..." : text;
            statusLabel.Text = shown;
            try { statusLabel.Refresh(); } catch { }
        }
    }
}
