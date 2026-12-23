# FB-Live-Monitor (FBLM)

Deine FB kann zur Diagnose alle Datenpakete im Wireshark-Format mitschneiden. Sie helfen dir bei einer genauen Analyse komplexerer Probleme 

Native Windows-App zur **Live-Überwachung des FRITZBox-Netzwerkverkehrs**: Welcher Client im Heimnetz verbindet sich wohin — passiv, ohne Proxy, ohne Installation. Alles KI.

![Screenshot](FBLM.png)


*English summary below.*

---

## Funktionen

- **Verbindungen live:** Tabelle aller Verbindungen (Client → Ziel), sortierbar, mit Land-Flaggen, Kategorien (Streaming, KI, Social, …) und stabiler Auswahl beim Aktualisieren
- **Geräteprofil:** Doppelklick auf ein Gerät zeigt Fakten (OS-Hinweise, DHCP, TLS, MAC), Protokollfarben und Anzahl der Verbindungsziele sowie ein Timeline-Chart und alle Ziele mit Suche und HTML-Export — Rechtsklick sucht per DuckDuckGo oder öffnet `http://IP`
- **Probleme automatisch erkannt:** ICMP-/DNS-Fehler, MAC-Wechsel (Zufalls-MAC), Portscan, SYN ohne SYN-ACK, RST, HTTP-5xx, zweiter DHCP-Server (Rogue-DHCP), DoH/DoT-Hinweise — optional als Windows-Benachrichtigung; Einträge bleiben erhalten und sind durchsuchbar
- **Namen & Hersteller:** DNS/mDNS/SSDP-Namen, OUI-Herstellererkennung über austauschbare `FB-Live-Monitor.ini`
- **Suche & Filter & Export:** Volltextsuche über alle Verbindungen, Filter pro Gerät, HTML-Export (designabhängig hell/dunkel) — Suche, Export und Filter liegen zusammen in einer Werkzeugzeile
- **Zwei Zusatzfenster:** *Analysen* mit Problemen und Payload; *FB* (maximiert) mit FB-Ereignissen und TR-064 (Geräteliste als Tabelle mit Name, IP, MAC, Profil, WAN, Anbindung WLAN/LAN, Band, Tempo und WLAN-Details wie Signal/Kanalbreite/Standard, sofern die Box es meldet, sowie Kindersicherungs-Sperren, allen gelesenen WLAN-Werten und einer Rubrik „Schalter" mit allen rein lesend ausgelesenen Box-Einstellungen (Sicherheit, Fernzugriff, UPnP, MyFritz, DHCP, WAN, WLAN, Speicher, Telefonie, System); beim Verbinden geladen, etwa einmal pro Minute aktualisiert; Tabellenhöhe und Spaltenbreiten ziehbar, IP numerisch sortierbar, Positionen gespeichert), jeweils mit Suche und HTML-Export. Der FB-Button öffnet das maximierte Fenster; dessen Mitschnitt-Button ruft die Mitschnittseite im Browser auf. Das Info-Fenster verweist unten auf das Projektrepository
- **Payload-Analyse (optional):** Klartext von DNS, HTTP, MQTT und NTP mit Details (Query-Typ und Antwort-IPs, Methode/Status/Content-Type/Server, MQTT-Topic, NTP-Version), Warnungen (NXDOMAIN, DNS-Tunnel-Verdacht, Basic-Auth oder Zugangsdaten im Klartext, WebSocket) und Redaktions-Zähler; Payload-Suche und eigener HTML-Export. Standardmäßig aus, sensible Felder werden automatisch entfernt, nie geloggt
- **Oberfläche:** dunkel/hell, Deutsch/Englisch, Kompakt-Infos zur Box in der Kopfleiste
- **WLAN-schonender Mitschnitt:** Standardmäßig `snaplen=64` (nur Header: IP, Port, Flags), dazu optional `capturefilter=` in `settings.txt` (z. B. `not host <eigene-IP>`). Volumen/Raten nutzen weiter die Original-Paketlänge; die tatsächliche Mitschnitt-Bandbreite steht in `FBLM_monitor.log`. Für Payload-Analyse `snaplen=128`, für volle Pakete `1600`. Bei WLAN-PC ist ein LAN-Kabel die sauberste Lösung (Halbduplex)
- **Datenschutz zuerst:** alles passiv, keine Passwörter/SIDs in Logs, Runtime-Daten nur lokal im Rechner-Ordner, GeoIP optional (nur öffentliche Ziel-IP an RIPEstat, EU/HTTPS), Payload-Anzeige standardmäßig aus und redigiert, nie geloggt

## Voraussetzungen

- Windows 10/11 (WinForms, .NET Framework 4 — ab Werk vorhanden)
- FRITZBox mit aktuellem FRITZOS (PBKDF2-Login `login_sid.lua?version=2`, Mitschnitt über `/cgi-bin/capture_notimeout`)
- Box-Passwort (wird **nie** gespeichert), PC im selben Heimnetz — kein Proxy, keine Adminrechte

## Bedienung

1. `FB-Live-Monitor.exe` starten
2. Box-Adresse (`fritzbox.local`), Benutzer (optional) und Passwort eingeben
3. **Start** — die Verbindungen erscheinen live; Einzelheiten in der integrierten Hilfe (**Info**-Button, 8 Seiten, DE/EN)

Die Option **Melden** in der Kopfleiste zeigt neue Probleme zusätzlich als Windows-Benachrichtigung an. **Schnittstelle** `all` erfasst auch WLAN-Clients; die Liste je Boxmodell wird lokal gemerkt. Der Button **FB** neben **Start** öffnet den Mitschnitt der Box im Standardbrowser — bei aktiver Sitzung ohne erneute Anmeldung (SID in der URL, nur lokal); Rechtsklick bietet auch die klassische Capture-Seite.

## Selbst bauen

Eine Quelldatei, kein Projektfile nötig (Windows-eigener C#-Compiler):

```powershell
$csc = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
& $csc /nologo /codepage:65001 /target:winexe /platform:anycpu `
  /out:"FB-Live-Monitor.exe" /win32icon:"fb_live_monitor.ico" `
  /r:System.dll /r:System.Core.dll /r:System.Drawing.dll `
  /r:System.Windows.Forms.dll /r:System.Web.Extensions.dll "FB-Live-Monitor.cs"
```

## Dateien

| Datei | Zweck |
|---|---|
| `FB-Live-Monitor.cs` | Gesamter Quelltext (eine Datei) |
| `FB-Live-Monitor.exe` | Fertiger Build |
| `FB-Live-Monitor.ini` | Kategorien, Hersteller-nach-Name, OUI-Wörterbuch (670), Suchdienst |
| `fb_live_monitor.ico` | Symbol (7 Größen) |

Die INI kann nach Bedarf angepasst werden (z. B. eigene Kategorien oder ein anderer Suchdienst) und wird beim nächsten Start übernommen.

## Datenschutz

Passive Beobachtung des eigenen Heimnetzes. Es gibt keinen Proxy, keinen Webserver, keine Cloud. Laufzeitdateien (Log, Namen, Cache) liegen ausschließlich lokal im Ordner mit dem Rechnernamen. Nur wenn **GeoIP** aktiviert ist, werden öffentliche Ziel-IPs verschlüsselt an RIPEstat (RIPE NCC, Niederlande) gesendet. Die eigene IP im Titel kommt ausschließlich lokal aus der Box (TR-064); bei CGNAT wird sie als `WAN <private IP>` gekennzeichnet. Ebenfalls aus der Box: der Zeitpunkt der Internetverbindung (`Online seit`) und die Zahl aktiver Geräte (`Box: N`).

## Rechtlicher Hinweis

FB-Live-Monitor ist ein unabhängiges, privates, nicht-kommerzielles Projekt und steht in keiner Verbindung zum Hersteller der hier beschriebenen Geräte. Die Begriffe „FRITZBox" und „FRITZOS" werden ausschließlich beschreibend verwendet. Offizieller Rechtshinweis des Herstellers: [fritz.com/policies/legal-notice](https://fritz.com/policies/legal-notice)

## License

[MIT](LICENSE) — © 2026 FrankPA

---

## English

Your FB can capture all data packets in Wireshark format for diagnostic purposes. These captures can help you analyze more complex problems in detail.

**FB-Live-Monitor** is a native Windows app (WinForms, single C# file) that watches your FRITZBox home network live: which client connects where — passively, no proxy, no installation.

- Live connection table (client → destination) with country flags, categories, stable sorting/selection
- Per-device profile: facts, protocol colours and number of destinations, timeline chart, all destinations, right-click search (`http://IP`, DuckDuckGo)
- Automatic issue detection: ICMP/DNS errors, MAC changes, port scans, SYN without SYN-ACK, RST, HTTP 5xx, rogue DHCP, DoH/DoT hints — optional Windows notifications; entries are kept and searchable
- Search, per-device filter and HTML export in one toolbar row; dark/light theme, German/English UI
- Analysis window: issues, payload, box events and all TR-064 values in detail in a separate window (narrow button below Start/FB/Info), each with search and HTML export showing the path; opens maximized, position and size are saved
- Optional payload analysis: plain text from DNS, HTTP, MQTT and NTP with details (query type and answer IPs, method/status/content-type/server, MQTT topic, NTP version), warnings (NXDOMAIN, DNS tunnelling suspicion, basic auth or credentials in clear text, WebSocket) and redaction counters; payload search and its own HTML export. Off by default, sensitive fields removed automatically, never logged
- Privacy first: fully passive, passwords/SIDs never logged, runtime files stay local, GeoIP optional (public destination IPs only, sent via HTTPS to RIPEstat in the EU; own IP read locally from the box), payload view off by default and redacted
- The **FB** button next to **Start** opens the box's capture page in your browser — already logged in when a session is active (SID in the URL, local only); right-click offers the classic page as well

**Requirements:** Windows 10/11, .NET Framework 4 (built into Windows), FRITZBox with recent FRITZOS, box password (never stored).

**Build:** see the single `csc.exe` command above — no Visual Studio required.

### Legal notice

FB-Live-Monitor is an independent, private, non-commercial project and is not affiliated with the manufacturer of the devices described here. The terms "FRITZBox" and "FRITZOS" are used descriptively only. Official legal notice of the manufacturer: [fritz.com/policies/legal-notice](https://fritz.com/policies/legal-notice)

Licensed under the [MIT License](LICENSE).
