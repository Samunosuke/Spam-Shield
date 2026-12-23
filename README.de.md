# Spam Shield für THUNDERBIRD

**Zielplattform:** Thunderbird 128 ESR bis 158.0.1+ (64-Bit, Manifest V3)  
**Lizenz:** [MIT License](LICENSE) · **Datenschutz:** [Datenschutzerklärung](PRIVACY.md) · **English Version:** [README.md](README.md)

---

### 📌 Kurzbeschreibung (für Thunderbird Add-ons / ATN)

> Erkennt modernen E-Mail-Spam zuverlässig anhand von 12 mehrstufigen Prüfungen: lokale Header- & Impersonation-Anomalien sowie optionale (Opt-In) Abfragen per DNS-over-HTTPS, SPF, DKIM, DMARC, Domain-Alter (RDAP), DNS-Blacklists, Spam-Baukasten-Mustern und Web-DNS – inklusive Expertenmodus, Whitelist/Blacklist, pausierbarem Ordner-Scan und Live-Diagnose.

---

## Hintergrund & Funktionsweise

Klassische Spam-Filter oder einfache DNS-Prüfungen scheitern häufig an modernen Spam-Wellen: Spammer registrieren heute automatisiert günstige Wegwerf-Domains (z. B. `snismirpel.com`, `esourl.org`, `gottlieb.relusnelar.org`, `logicvanta.info`, `denesik.heatrica.shop`, `initives.org`), richten dafür per Skript gültige `A`-, `MX`-, `SPF`- und `DKIM`-Einträge ein und schalten identische Alibi-Websites (automatisierte RSS-News-Scraper) live. Da in der Browser-/Thunderbird-WebExtension-Sandbox aus Sicherheitsgründen keine echten ICMP-Pings oder Raw-TCP-Sockets möglich sind, kombiniert dieses Add-on **12 mehrstufige Prüfungen über lokale E-Mail-Header-Analyse sowie optionale, standardmäßig deaktivierte (Opt-In) Abfragen per DNS-over-HTTPS (DoH), RDAP (WHOIS-Nachfolger) und Spam-Kit-Fingerprinting**:

> **Datenschutz by Default (Opt-In):** Externe Abfragen an Cloudflare DoH (`https://cloudflare-dns.com/dns-query`) sowie IANA/RDAP (`https://data.iana.org/rdap/dns.json` und TLD-RDAP-Server) sind **standardmäßig deaktiviert**. Ohne ausdrückliche Aktivierung in den Einstellungen arbeitet Spam Shield vollständig lokal (`Whitelist`/`Blacklist`, `Header-Anomalien`, `Authentication-Results`). E-Mail-Texte, Betreffzeilen, Empfängeradressen oder Anhänge werden niemals übertragen.

| Nr. | Prüfung | Beschreibung | Standard-Score bei Fehler |
| :--- | :--- | :--- | :--- |
| **0a** | **Whitelist (Höchste Priorität)** | Prüft, ob die Absender-E-Mail (`info@firma.de`) oder Domain (`*.firma.de` / `firma.de`) auf der Whitelist steht. **Zieht immer vor der Blacklist** und überspringt alle DNS-Abfragen. | `0` (Sofort **OK**) |
| **0b** | **Blacklist** | Prüft, ob die Absender-E-Mail oder Domain (inkl. Subdomain-Wildcard wie `*.relusnelar.org`) auf der Blacklist steht. | `-1000` (Sofort **SPAM**) |
| **1** | **Domain-Existenz (`A` / `AAAA` / `MX`)** | Prüft, ob die Domain im DNS überhaupt existiert (kein `NXDOMAIN`). Schlägt dies fehl, wird standardmäßig sofort abgebrochen. | `-100` |
| **2** | **DNSSEC-Signatur (`AD`-Flag)** | Prüft, ob die DNS-Antwort kryptografisch per DNSSEC authentifiziert ist. | `-10` |
| **3** | **MX-Record vorhanden** | Prüft, ob die Absender-Domain selbst über Mail-Exchange-Server verfügt. | `-20` |
| **4** | **SPF-Record vorhanden (`v=spf1`)** | Prüft, ob ein gültiger SPF-TXT-Eintrag für die Domain veröffentlicht wurde. | `-50` |
| **5** | **DKIM-Signatur & DNS-Key (`s=` / `d=`)** | Liest Selektor (`s=`) und Signing-Domain (`d=`) aus dem `DKIM-Signature`-Header und prüft den Public-Key unter `<selector>._domainkey.<domain>`. | `-20` |
| **6** | **DMARC-Richtlinie (`_dmarc`)** | Prüft, ob ein DMARC-Record existiert und eine aktive Richtlinie (`p=quarantine` oder `p=reject`) durchsetzt. Wegwerf-Spam-Domains nutzen meist kein DMARC oder nur `p=none` (keine Durchsetzung). | `-20` |
| **7** | **Domain-Alter / NRD via RDAP** | Fragt über das offizielle IANA-RDAP-Bootstrap-Verzeichnis das Registrierungsdatum der Hauptdomain ab. Ist die Domain jünger als das konfigurierte Mindestalter (Standard: **90 Tage**), gilt sie als *Newly Registered Domain (NRD)*. *(Unterstützt eine Länder-TLD wie `.de` kein öffentliches RDAP, erfolgt kein Abzug).* | `-40` |
| **8** | **DNS-Blacklist (Domain & Server-IP)** | Prüft die Hauptdomain (`dbl.nordspam.com`, `dbl.spamhaus.org`) sowie die Einlieferungs-/A-Record-IPv4 (`bl.nordspam.com`, `bl.spamcop.net`, `ix.dnsbl.manitu.net`, `bl.0spam.org`, `dnsbl.dronebl.org`) auf bekannte Spam-Einträge. Einzelne Listen können separat aktiviert/deaktiviert werden (z. B. *0spam* bei False-Positives), und die **Mindestanzahl an Treffern** (Standard: `2`) ist frei einstellbar. | `-80` |
| **9** | **SPF-Absender-IP-Abgleich (`Received`)** | Wertet `Authentication-Results` / `Received-SPF` sowie die tatsächliche Einlieferungs-IP aus den `Received`-Headern gegen die im SPF-Record freigegebenen IPv4-Adressen aus. | `-40` |
| **10** | **Spam-Baukasten-Fingerabdruck** | Erkennt automatisiert provisionierte Spam-Domains anhand kombinierter DNS-Generator-Muster (`p=none; rua=mailto:postmaster@...; ruf=mailto:dmarc@...`, Self-MX `10 <domain>` + Raw-IP-SPF `v=spf1 a mx ip4:... -all`, redundante A-Record-IPs, Snowshoe-Subnetz-IPs, Wegwerf-Subdomains). Siehe [SPAM_KIT_FINGERPRINT.md](SPAM_KIT_FINGERPRINT.md). | `-80` |
| **11** | **Header- & Impersonation-Anomalien** | Rein lokale Header-Prüfung (ohne Netzwerkabfragen) mit einzeln schaltbaren Merkmalen: `Reply-To`-Domain-Abweichung, `iprev=fail` in `Authentication-Results`, fremde Domain im `From`-Namen bzw. URL-/Pfadmuster im Local-Part, gefälschter persönlicher `X-Mailer` mit Bulk-Headern / Template-Platzhalter in `Message-ID` sowie optionales Provider-Spam-Flag (`X-Spam-Flag: YES`, Standard: **aus**). | `-25` *je Treffer* |
| **12** | **Website-DNS vorhanden (Apex / `www`)** | Prüft per DoH, ob für die Absender-Domain oder `www.<domain>` mindestens ein Web-DNS-Eintrag (`A`/`AAAA`) existiert. | `-15` |

### Beispielrechnung an einer modernen Spam-Domain (`snismirpel.com`)
Obwohl der Spammer für `snismirpel.com` gültige `A`-, `MX`-, `SPF`- und `DKIM`-Records eingerichtet hat:
- Kein DNSSEC: **`-10`**
- DMARC steht nur auf `p=none` (keine Durchsetzung): **`-20`**
- Domain ist laut RDAP erst wenige Wochen alt (`< 90 Tage`): **`-40`**
- Spam-Baukasten-Muster erkannt (Self-MX + Raw-IP-SPF + Generator-DMARC): **`-80`**
- **Gesamt-Score:** **`-150`** (weit unter dem Standard-Schwellenwert von `-50`).
- Die E-Mail wird zuverlässig als **SPAM** eingestuft.

---

## Features & Benutzeroberfläche

1. **Kontextmenü-Integration in Thunderbird**
   * **Rechtsklick auf einen Ordner** in der Ordnerliste -> *„Ordner auf Spam-Domains prüfen (Spam Shield)“*
   * **Rechtsklick auf markierte E-Mail(s)** in der Nachrichtenliste ->
     * *„Ausgewählte E-Mail(s) auf Spam-Domain prüfen (Spam Shield)“*
     * *„Absender-E-Mail / Absender-Domain (`*.domain`) zur Whitelist hinzufügen“*
     * *„Absender-E-Mail / Absender-Domain (`*.domain`) zur Blacklist hinzufügen & als Spam behandeln“*
2. **Toolbar-Popup ([popup.html](popup.html))**
   * Schnellzugriff zum Prüfen des aktuell geöffneten Ordners oder der markierten E-Mails.
   * Direkt-Umschalter für den **Evaluierungs- / Dry-Run-Modus**.
   * Live-Fortschrittsbalken inkl. **Pause / Weiter**- und **Abbrechen (`⏹`)**-Buttons sowie Kompaktansicht der letzten 12 geprüften E-Mails inkl. `+WL` / `⛔BL`-Schnellbuttons.
3. **Konfigurations- & Live-Diagnose-Seite ([options.html](options.html))**
   * **Seitenmenü im Thunderbird-Stil**: Klar getrennt in *Allgemein & Datenschutz*, *Prüfregeln & Scores*, *Whitelist & Blacklist*, *Scan & Domain-Tester* sowie *Live-Diagnose* (volle Breite) samt URL-Hash-Routing und gemeinsamer sticky Speichern-Leiste.
   * **Normal- vs. Expertenmodus**: Im Normalmodus bleiben komplexe Score-Gewichtungen, Detail-Checkboxen und Cache-Optionen ausgeblendet; per Umschalter im Header stehen alle Optionen bereit.
   * **Konfigurierbarer, persistenter DNS-/RDAP-Cache**: Antworten werden optional in `storage.local` gespeichert (Standard: DNS-TTL `60 Min.`, RDAP-TTL `24 Std.`, max. `1.000` Einträge pro Cache) mit debounced Writes und automatischem Überspringen von Wartezeiten bei Cache-Treffern.
   * **Sprache / Language (DE / EN)**: Die gesamte Benutzeroberfläche (Popup, Optionen, Diagnose-Tabelle, Tooltips und Thunderbird-Kontextmenüs) ist zweisprachig. Standard ist *Automatisch* basierend auf der Thunderbird-/Browser-Sprache.
   * **Whitelist- & Blacklist-Verwaltung**: Unterstützt einzelne E-Mail-Adressen (`user@domain.tld`) sowie ganze Domains inkl. Subdomains (`*.relusnelar.org` oder `relusnelar.org`), JSON/CSV-Import & -Export sowie Löschen mit Bestätigung. Die Whitelist hat immer Vorrang vor der Blacklist.
   * Alle 12 Prüfungen einzeln aktivierbar/deaktivierbar und im Score frei anpassbar.
   * **Modulare DNS-Blacklists (Check 8)**: Einzelne Listen wie *Nordspam*, *Spamhaus DBL*, *SpamCop*, *NiX Spam / manitu*, *0spam* und *DroneBL* lassen sich separat an- und abschalten. Über das Feld **Min. Treffer** (Standard: `2`) kann festgelegt werden, wie viele Listen mindestens anschlagen müssen, bevor der Punktabzug greift (hilft effektiv gegen False-Positives auf einzelnen Listen).
   * Einstellbarer **Spam-Schwellenwert** (Standard: `< -50`) und **Dry-Run-Modus** (Standard: **ein** – nur bewerten & loggen, ohne E-Mails zu verschieben).
   * **Ordner-Scan mit Pause / Weiter & Abbrechen**: Manuelle Ordnerprüfungen können direkt im Fortschrittsbalken pausiert, fortgesetzt oder abgebrochen werden.
   * **Live-Domain-Tester**: Beliebige Domain oder E-Mail-Adresse (optional mit `DKIM-Signature`-Header) live gegen alle aktivierten Regeln (inkl. Whitelist/Blacklist) testen.
   * **Live-Diagnose-Tabelle**: Zeigt die letzten *X* (Standard: 100) bewerteten E-Mails mit Einzel-Badges, detaillierten Tooltips (Hover), auf 2 Zeilen begrenzten Betreffs, Suchfunktion, Status- & Score-Filter sowie **Schnell-Buttons (`+WL Mail`, `+WL *.Dom`, `⛔BL Mail`, `⛔BL *.Dom`) und Rechtsklick-Kontextmenü** direkt in der Historie.

---

## Build & Installation

Zum Erstellen des Add-on-Pakets (`spam.shield.xpi`):
```bash
./pack.sh
```

Installation in Thunderbird über **Add-ons-Verwaltung (`Strg + Umschalt + A`) -> Zahnrad-Symbol -> „Add-on aus Datei installieren…“ -> `spam.shield.xpi`**.

