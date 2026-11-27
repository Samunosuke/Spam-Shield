# v 1.9
- [x] Header & Impersonation Anomalies check (Reply-To mismatch, iprev=fail, foreign domain in From, forged X-Mailer/template Message-ID, opt-in upstream X-Spam-Flag)
- [x] Website DNS presence check (Apex / www A/AAAA via DoH)
- [x] Normal vs. Advanced Mode in Settings UI
- [x] Modularize evaluation logic into `checks.js` (`DomainValidator`, `HeaderAnomalyDetector`, `SpamKitDetector`)
- [ ] Sync settings between devices? Save settings in email account? (imap?)
- [ ] Collapsable option blocks?

# v 2.0
- [ ] Thunderbird mobile support?
- [ ] Curated/configurable Brand-Keyword Impersonation list (e.g. matching "ChatGPT Plus" against official OpenAI domains)
- [ ] Optional "Penalize unknown domain age (RDAP unavailable)" toggle (Advanced Mode, default: off)
