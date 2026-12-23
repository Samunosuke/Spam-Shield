# Changelog

All notable changes to **Spam Shield** are documented in this file.

## [1.9.0] - 2026-12-23

### Added
- **Header & Impersonation Anomalies Check (`background.js`, `options.html`, `options.js`, `popup.js`, `i18n.js`):**
  - Added purely local header analysis (zero network requests) with individual toggles and per-indicator penalties (`-25` default per hit):
    - `Reply-To` registrable domain mismatch against `From` domain
    - Reverse DNS failure (`iprev=fail` in `Authentication-Results`)
    - Foreign domain embedded in `From` display name (known TLDs) or local-part URL/path patterns (ignoring dotted usernames like `first.last@...`)
    - Forged personal `X-Mailer` (e.g. `iPhone Mail`) combined with bulk headers (`Feedback-ID` / `List-Unsubscribe`) or unexpanded template placeholders in `Message-ID`
    - Upstream mail server spam flags (`X-Spam-Flag: YES` / `UI-InboundReport: junk:`, default: off)
- **Website DNS Presence Check (`background.js`, `options.html`, `options.js`, `popup.js`, `i18n.js`):**
  - Checks via existing Cloudflare DoH whether the sender domain or `www.<domain>` has web-hosting DNS records (`A`/`AAAA`).
- **Normal vs. Advanced Settings Mode (`options.html`, `options.js`, `styles.css`, `i18n.js`):**
  - Added an **Advanced Mode** toggle in the Options header (default: off / Normal Mode) that hides granular score weights, sub-check checkboxes, DNSBL provider grids, and advanced fields for a cleaner default UI.
- **Explicit Opt-In for External Lookups (`background.js`, `checks.js`, `options.html`, `options.js`, `styles.css`, `i18n.js`):**
  - Made both Cloudflare DoH (`enableDoHLookups`) and RDAP (`enableRdapLookups`) lookups **opt-in and off by default** with hard guards before every `fetch()` call, satisfying Mozilla ATN review requirements.
  - Added a prominent **Privacy & External Network Lookups (Opt-In)** card at the top of `options.html` disclosing each service and all transmitted data fields in DE/EN.
  - Local checks (`Whitelist`, `Blacklist`, `Header Anomalies`, and header-based `Authentication-Results` checks) continue to operate offline with zero network calls.
  - Opens `options.html` automatically on fresh install (`runtime.onInstalled` with `reason === 'install'`) so new users can review and enable the opt-in lookups.
- **Pause / Resume & Cancel for Manual Scans (`background.js`, `options.html`, `options.js`, `popup.html`, `popup.js`, `styles.css`, `i18n.js`):**
  - Added Promise-based pause/resume and cancel controls (`TOGGLE_PAUSE_SCAN`, `CANCEL_SCAN`) to `scanMessageList()` with zero polling.
  - Added **Pause / Resume** and **Cancel** buttons in the Options `#scanBanner` and **Pause / Resume** plus an icon-only **Cancel** (`⏹`) button in the toolbar popup.
- **Configurable & Persistent DNS/RDAP Cache (`background.js`, `options.html`, `options.js`, `i18n.js`):**
  - Added persistent caching in `storage.local` with debounced writes (2s), TTL expiry pruning, and max-entry eviction (`persist: true`, DNS TTL `60` min, RDAP TTL `1440` min, max `1000` entries per cache).
  - Recomputes RDAP `ageDays` dynamically from cached `regDate` and exposes cache settings in Advanced Mode under `#settings`.
  - Skips the 50 ms per-message scan throttle whenever a message is evaluated solely from cache/local checks (no live DoH/RDAP fetch).

### Changed
- **Thunderbird-Style Sidebar Navigation in Options (`options.html`, `options.js`, `styles.css`, `i18n.js`):**
  - Replaced the single long options page with a sticky left sidebar (`#settings`, `#checks`, `#lists`, `#tools`, `#diagnostics`) featuring URL hash routing, full-width Live Diagnostics, responsive mobile/narrow-window collapse (`<= 820px`), and a shared sticky Save/Reset footer bar for `#settings` and `#checks`.
  - Removed the shield emoji prefix from the Options header title (`opt_header_title`).
- **Modularized Evaluation Logic (`checks.js`, `background.js`, `manifest.json`):**
  - Extracted `DomainValidator`, `HeaderAnomalyDetector`, and `SpamKitDetector` into `checks.js` (loaded before `background.js` in `manifest.json`) with small single-purpose methods and shared `runCheck` / `runSyncCheck` helpers, keeping `validateDomainDetailed`, `evaluateHeaderAnomalies`, and `evaluateSpamKitFingerprint` as backwards-compatible wrappers.
- **Unified Translation Helper (`i18n.js`, `background.js`, `checks.js`, `options.js`):**
  - Consolidated local `L()` / `tr()` wrappers into shared `setI18nLanguage()` and `tr()` functions in `i18n.js`.
- **Major Scan Performance Improvements (`background.js`, `checks.js`):**
  - Parallelized independent network checks (`SPF`, `DKIM`, `DMARC`, `DNSBL`, `Web-DNS`, `RDAP`) inside `DomainValidator.validate()` via `Promise.all()`.
  - Switched `extractEmailFromAuthor()` to fast synchronous regex parsing first (falling back to `parseMailboxString()` only for unusual RFC 5322 formats), eliminating ~150–500 ms IPC overhead per email.
  - Added in-memory buffering and debounced writes for `messageEvalCache` (1.5s) and `diagnosticLog` (1.0s, throttled UI updates every 500 ms) with immediate flush on scan completion, cutting cached per-message evaluation time from ~1.5 s down to ~10 ms.

### Fixed
- **In-Email Banner Quick-Action Tooltips (`background.js`):**
  - Fixed mismatched tooltip keys (`btn_*_title` → `title_*`) so localized Whitelist/Blacklist button tooltips display properly.
- **Manual Folder Scan in Options (`background.js`, `options.html`, `options.js`):**
  - Fixed `GET_FOLDERS` → `GET_ALL_FOLDERS` mismatch in `KNOWN_RUNTIME_ACTIONS` and updated `getAllFoldersList()` to read `acc.rootFolder.subFolders` (Thunderbird 128+ MV3).
  - Hardened `getActiveMailTab()` / `SCAN_SELECTED_MESSAGES` and removed the two tab-dependent scan buttons from Options (keeping folder dropdown scan + context menus).

## [1.8.1] - 2026-11-26

### Fixed
- **Enforced HTTPS-Only RDAP & Fetch Guards (`background.js`):**
  - Removed the `urls[0]` fallback in `getRdapTldMap()` so non-`https://` RDAP endpoints from the IANA bootstrap list are never selected.
  - Added explicit `https://` prefix validation in `getDomainAgeRDAP()` and `measureLatency()` before issuing `fetch()` requests.
- **Updated Privacy Policy (`PRIVACY.md`):**
  - Documented all external query details (registrable sender domains sent to per-TLD HTTPS RDAP servers; sender domains, DKIM selector names, `_dmarc` names, and DNSBL query hosts built from sender domains and `Received`-header IPs sent to Cloudflare DoH) and explicitly noted that the add-on does not expose itself to websites.
- **Live Diagnostics Subject Clamping (`styles.css`):**
  - Clamped subject cells in the Live Diagnostics table to 2 lines with ellipsis (`line-clamp: 2`) while keeping the full subject available on hover.

## [1.8] - 2026-11-13

### Added
- **Whitelist & Blacklist Import / Export (`options.html`, `options.js`, `background.js`):**
  - Added individual **Export JSON** and **Export CSV** actions for Whitelist, Blacklist, and **Both Lists (Combined)**.
  - Added individual **Import (JSON/CSV)** and **Import Both** actions with strict list-type validation:
    - JSON exports include explicit `whitelist` / `blacklist` object keys; CSV exports include explicit `#WHITELIST` / `#BLACKLIST` section headers.
    - Unmarked files or files containing only the opposite list are rejected with an error to prevent accidental cross-imports (e.g. importing a Blacklist as a Whitelist).
    - Loading a combined file via single-list import only imports the matching list and displays a notice.
  - **Smart Domain Subsumption on Merge:** Adding or importing a domain rule (e.g. `*.email.com`) automatically replaces existing email-specific entries for the same domain (e.g. `some-name@email.com`).
- **Clear Whitelist / Blacklist with Confirmation:**
  - Added **Clear** buttons for both Whitelist and Blacklist with a confirmation prompt showing the entry count before deletion.
- **Move Whitelisted Emails from Spam to Inbox (`moveWhitelistedToInbox`, default: enabled):**
  - Added an option to automatically clear the Junk flag and move whitelisted messages back to the Inbox — strictly only when the message is currently located in a Spam/Junk folder.
- **Live Diagnostics Improvements (`options.html`, `options.js`, `background.js`):**
  - **Open Email:** Double-clicking any row in Live Diagnostics or choosing **Open Email** from its right-click context menu opens the message directly in Thunderbird (`messageDisplay.open`), using `headerMessageId` as a fallback if the message was moved.
  - **Score Filter:** Added a max-score numeric filter (`Score < …`) to show only emails scoring below the entered threshold.
  - **Whitelist & Blacklist Filters:** Added *Whitelist matches only* and *Blacklist matches only* filter options to the Live Diagnostics status dropdown.

### Changed
- **Safer Out-of-the-Box Defaults for New Installations:**
  - Enabled **Dry-Run Mode** (`dryRun: true`) by default so new users can evaluate results before emails are moved to Junk.
  - Increased **DNSBL Minimum Hits** (`checks.dnsbl.minHits`) default from `1` to `2` to reduce false positives from single-blocklist hits.
  - Disabled **Thunderbird Message Tagging** (`tagEvaluatedMessages: false`) by default for new installations.
  - Existing users keep their previously saved settings in `storage.local`.

## [1.7] - 2026-11-10

### Added
- **In-Email Validation Banner (`message_banner.js`, `message_banner.css`):**
  - Displays overall status and score badge (`OK`, `DRY-RUN`, `SPAM`, `WHITELIST`), all individual check pills (`DNS`, `DNSSEC`, `MX`, `SPF`, `DKIM`, `DMARC`, `Age`, `DNSBL`, `SPF-IP`, `Spam-Kit`) with full hover tooltips, a re-check button (`↻`), and 1-click quick-action buttons (`+WL Mail`, `+WL *.Dom`, `⛔BL Mail`, `⛔BL *.Dom`) directly at the top of opened emails.
  - Injected via Thunderbird's Manifest V3 `scripting.messageDisplay` API inside an isolated Shadow DOM (with automatic Light/Dark mode support) so email HTML styles cannot break the banner layout.
- **Message Display Toolbar Badge (`message_display_action`):**
  - Added a toolbar action button inside the message display header showing dynamic score/status badges (`OK`, `WL`, `BL`, or numeric score) synchronized via `messageDisplay.onMessagesDisplayed`.
- **Colored Context Menu Icons:**
  - Added green Whitelist (`+`) and red Blacklist (`–`) icons alongside the Spam Shield scan icon inside the message list right-click submenu for faster visual recognition.
- **Thunderbird Message Tagging (`messagesTags`):**
  - Added configurable color-coded Thunderbird tags (`Spam Shield: OK`, `Spam Shield: Spam`, `Spam Shield: Dry-Run`, `Spam Shield: Whitelist`) visible in the message list's *Tags* column while preserving existing user tags.
- **Persistent Per-Message Evaluation Cache:**
  - Stored up to 3,000 evaluation results in `storage.local` (`messageEvalCache`) indexed by `headerMessageId`, ensuring scores and check badges persist across folder moves and Thunderbird restarts.
- **New Configuration Options:**
  - Toggle in-email badges & quick-action banner (`showMessageBanner`, default: enabled).
  - Toggle automatic evaluation when opening unscanned emails (`autoCheckOnDisplay`, default: disabled — displays a manual `🛡️ Check` button when off).
  - Toggle automatic Thunderbird tag assignment (`tagEvaluatedMessages`, default: enabled).
  - Deduplicated in-flight evaluations (`evaluateDisplayedMessageOnce`) so concurrent display triggers never execute duplicate DNS/RDAP lookups.

### Changed
- **CSS & Code Refactoring:**
  - Refactored `renderBanner` in `message_banner.js` into focused helper builders and moved banner styling into a dedicated `message_banner.css` file.
  - Extracted static inline styles from `popup.js` and `options.js` into semantic CSS classes in `styles.css`.
  - Consolidated duplicate status hex colors in `background.js` into a shared `STATUS_COLORS` constant.

### Fixed
- **Options Page Responsive Layout:**
  - Adjusted `.grid-2` breakpoint (`minmax(520px, 1fr)`), added `min-width: 0` grid safeguards, wrapped `.settings-table` in a scrollable `.settings-table-wrap` container, and switched `.dnsbl-providers-list` to auto-fitting columns so narrow windows no longer cause table borders or controls to overflow card boundaries.
- **Auto-Evaluation on Email Open:**
  - Fixed a guard conflict in `message_banner.js` (`initBanner`) that prevented `triggerEvaluation()` from dispatching `EVALUATE_DISPLAYED_MESSAGE` when `autoCheckOnDisplay` was enabled.

---

## [1.6] - 2026-11-08

### Added
- **Rebranding & Visual Identity:** Renamed add-on to **Spam Shield** (`spam-shield@addon.mozilla.org`) with custom shield icon assets.
- **Bilingual Support (EN/DE):** Added full English and German localization (`i18n.js`) with automatic browser/Thunderbird locale detection and a manual language selector.
- **Modular DNSBL Configuration:**
  - Added individual enable/disable toggles per blacklist provider (*Nordspam*, *Spamhaus DBL*, *SpamCop*, **NiX Spam / manitu**, *0spam BL*, and **DroneBL**).
  - Added configurable minimum blacklist hit threshold (`minHits`, default: `1`) to prevent false positives from single aggressive lists.
  - Enriched DNSBL tooltips with the tested public IP/domain, RFC 5782 return code, and localized reason descriptions (e.g. spam-trap hit, phishing, malware).
- **Documentation:** Added English and German READMEs, Privacy Policy, License, and ATN-compliant HTML store descriptions (`docs/`).

### Changed
- **ATN Security Compliance:** Replaced all `innerHTML` assignments in `popup.js`, `options.js`, and `i18n.js` with safe DOM APIs (`createElement`, `replaceChildren`, `DOMParser`) and added comprehensive JSDoc comments.

### Fixed
- **Junk/Spam Folder Scanning Stability:** Added strict timeouts for DoH (4s), RDAP bootstrap (4s), `getHeaders()` (5s), and per-message validation (15s), and skipped redundant moves when messages are already inside a Junk/Spam/Trash folder.

---

## [1.5] - 2026-11-07

### Added
- **Spam-Kit Generator Fingerprint Detection:** Added DNS heuristics (`spamKitFingerprint`) to detect automated bulk-spam domains using Self-MX (`10 <domain>`), raw-IP SPF rules, generator DMARC templates, and snowshoe subnets.

### Changed
- **Minimized Host Permissions:** Removed wildcard `http://*/*` and `https://*/*` permissions, restricting network access strictly to `https://cloudflare-dns.com/*` and `https://data.iana.org/*`.

