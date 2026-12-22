/**
 * Purely local header anomaly detector (zero network requests).
 * Evaluates individual indicators and returns per-indicator score penalties.
 */
class HeaderAnomalyDetector {
    /**
     * Evaluates all enabled header anomaly indicators for a message.
     * @param {object|null} headers
     * @param {string} domain
     * @param {object} cfg
     * @returns {{ detected: boolean, count: number, delta: number, indicators: string[], info: string }}
     */
    static evaluate(headers, domain, cfg) {
        if (!headers || typeof headers !== 'object') {
            return {
                detected: false,
                count: 0,
                delta: 0,
                indicators: [],
                info: tr('info_ha_no_headers')
            };
        }

        const rootDomain = getRegistrableDomain(domain) || (domain || '').toLowerCase().trim();
        const indCfg = (cfg && cfg.indicators) || {};
        const indicators = [];

        if (indCfg.replyToMismatch !== false) {
            const hit = HeaderAnomalyDetector.checkReplyToMismatch(headers, rootDomain);
            if (hit) indicators.push(hit);
        }
        if (indCfg.iprevFail !== false) {
            const hit = HeaderAnomalyDetector.checkIprevFail(headers);
            if (hit) indicators.push(hit);
        }
        if (indCfg.foreignDomainInFrom !== false && rootDomain) {
            const hit = HeaderAnomalyDetector.checkForeignDomainInFrom(headers, domain, rootDomain);
            if (hit) indicators.push(hit);
        }
        if (indCfg.mailerTemplate !== false) {
            const hit = HeaderAnomalyDetector.checkMailerAndTemplate(headers);
            if (hit) indicators.push(hit);
        }
        if (indCfg.serverSpamFlag === true) {
            const hit = HeaderAnomalyDetector.checkServerSpamFlag(headers);
            if (hit) indicators.push(hit);
        }

        const count = indicators.length;
        const perHit = Number(cfg && cfg.score !== undefined ? cfg.score : -25);
        const delta = count * perHit;

        if (count > 0) {
            return {
                detected: true,
                count,
                delta,
                indicators,
                info: tr('info_ha_detected', { indicators: indicators.join(' | ') })
            };
        }

        return {
            detected: false,
            count: 0,
            delta: 0,
            indicators: [],
            info: tr('info_ha_none')
        };
    }

    /**
     * Checks whether Reply-To uses a different registrable domain than From.
     */
    static checkReplyToMismatch(headers, rootDomain) {
        const replyRaw = [].concat(headers['reply-to'] || []).join(', ');
        if (!replyRaw) return null;

        const replyDomains = [];
        const emailRe = /[a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,})/gi;
        let match;
        while ((match = emailRe.exec(replyRaw)) !== null) {
            const rDom = getRegistrableDomain(match[1]) || match[1].toLowerCase();
            if (rDom) replyDomains.push(rDom);
        }
        if (replyDomains.length > 0 && rootDomain && !replyDomains.includes(rootDomain)) {
            return tr('info_ha_reply_to', { replyDomain: replyDomains[0] });
        }
        return null;
    }

    /**
     * Checks whether the receiving mail server logged iprev=fail in Authentication-Results.
     */
    static checkIprevFail(headers) {
        const authRes = [].concat(headers['authentication-results'] || []).join(' \n ');
        if (authRes && /\biprev\s*=\s*fail\b/i.test(authRes)) {
            return tr('info_ha_iprev_fail');
        }
        return null;
    }

    /**
     * Checks for a foreign domain embedded in the From display name or local-part.
     */
    static checkForeignDomainInFrom(headers, domain, rootDomain) {
        const fromRaw = [].concat(headers['from'] || []).join(', ');
        if (!fromRaw) return null;

        // Split display name from the angle-bracketed email address if present
        const addrMatch = fromRaw.match(/^(.*?)<([^>]+)>/);
        const displayName = (addrMatch ? addrMatch[1] : '').trim();
        const emailAddr = (addrMatch ? addrMatch[2] : fromRaw).trim();
        const atIdx = emailAddr.lastIndexOf('@');
        const localPart = atIdx > 0 ? emailAddr.slice(0, atIdx) : '';

        const knownTlds = '(?:com|net|org|info|biz|io|co|me|tv|cc|eu|de|at|ch|uk|fr|nl|es|it|be|pl|cz|ru|us|ca|au|jp|cn|gov|edu|gv\\.at|co\\.uk|co\\.at)';
        const displayDomRe = new RegExp(`\\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\\.${knownTlds})\\b`, 'gi');

        // Check display name for embedded domains (e.g. "paypal.com" or "support@telekom.de")
        let dm;
        while ((dm = displayDomRe.exec(displayName)) !== null) {
            const candidate = dm[1].toLowerCase();
            const candRoot = getRegistrableDomain(candidate);
            if (candRoot && candRoot !== rootDomain && !rootDomain.endsWith(candRoot)) {
                return tr('info_ha_foreign_from', { found: candidate });
            }
        }

        // In the local-part (before @), ignore normal "first.last" / "verk.post" dots;
        // only flag when formatted like a URL/path or explicit www. domain (e.g. "kundenbetreuung.at/feedback/...")
        if (localPart) {
            const localPathDomRe = new RegExp(`(?:www\\.|https?://)([a-z0-9.-]+\\.${knownTlds})|\\b([a-z0-9-]+\\.${knownTlds})(?=/)`, 'gi');
            let lm;
            while ((lm = localPathDomRe.exec(localPart)) !== null) {
                const candidate = (lm[1] || lm[2] || '').toLowerCase();
                const candRoot = getRegistrableDomain(candidate);
                if (candRoot && candRoot !== rootDomain && !rootDomain.endsWith(candRoot)) {
                    return tr('info_ha_foreign_from', { found: candidate });
                }
            }
        }
        return null;
    }

    /**
     * Checks for forged personal X-Mailer headers with bulk headers or broken template Message-IDs.
     */
    static checkMailerAndTemplate(headers) {
        const xMailer = [].concat(headers['x-mailer'] || []).join(' ');
        const hasBulkHeaders =
            [].concat(headers['feedback-id'] || []).some(Boolean) ||
            [].concat(headers['list-unsubscribe'] || []).some(Boolean) ||
            [].concat(headers['list-unsubscribe-post'] || []).some(Boolean);
        const claimsPersonalClient = /\b(iPhone Mail|iPad Mail|Apple Mail|Mozilla Thunderbird)\b/i.test(xMailer);

        const messageId = [].concat(headers['message-id'] || []).join(' ');
        const hasBrokenTemplateId = /__(?:Date|Time|Email|Recipient|Token)\b|\{\{[^}]+\}\}|<LYRIS-[^>]*__/i.test(messageId);

        if ((claimsPersonalClient && hasBulkHeaders) || hasBrokenTemplateId) {
            return tr('info_ha_mailer_template');
        }
        return null;
    }

    /**
     * Checks for upstream mail server spam flags (X-Spam-Flag / UI-InboundReport).
     */
    static checkServerSpamFlag(headers) {
        const xSpamFlag = [].concat(headers['x-spam-flag'] || []).join(' ');
        const uiReport = [].concat(headers['ui-inboundreport'] || []).join(' ');
        if (/^\s*yes\b/i.test(xSpamFlag) || /^\s*junk:/i.test(uiReport)) {
            return tr('info_ha_server_spam');
        }
        return null;
    }
}

/**
 * Purely DNS-based spam-kit generator fingerprint detector (zero extra network calls).
 */
class SpamKitDetector {
    /**
     * Evaluates DNS provisioning indicators for automated bulk-spam domain generators.
     * @param {string} domain
     * @param {string[]} aRecordIps
     * @param {object|null} mxRecordData
     * @param {string|null} spfRecord
     * @param {{ record: string, policy: string|null }|null} dmarcRes
     * @returns {{ detected: boolean, info: string, indicators: string[] }}
     */
    static evaluate(domain, aRecordIps, mxRecordData, spfRecord, dmarcRes) {
        const cleanDom = (domain || '').toLowerCase().trim();
        const rootDom = getRegistrableDomain(cleanDom) || cleanDom;
        const dnsIndicators = [];

        if (SpamKitDetector.hasGeneratorDmarc(dmarcRes, cleanDom)) {
            dnsIndicators.push(tr('info_kit_dmarc'));
        }

        const hasSelfMx10 = SpamKitDetector.hasSelfMx10(mxRecordData, cleanDom);
        const cleanSpf = spfRecord ? spfRecord.replace(/"/g, '').trim().toLowerCase() : '';
        const isRawIpSpf = SpamKitDetector.isRawIpSpfTemplate(cleanSpf);

        if (hasSelfMx10 && isRawIpSpf) {
            dnsIndicators.push(tr('info_kit_mx_spf'));
        }

        if (isRawIpSpf) {
            const dupIp = SpamKitDetector.findDuplicateARecordIp(aRecordIps, cleanSpf);
            if (dupIp) {
                dnsIndicators.push(tr('info_kit_dup_ip', { ip: dupIp }));
            }

            const snowshoe = SpamKitDetector.findSnowshoePrefix(cleanSpf);
            if (snowshoe) {
                dnsIndicators.push(tr('info_kit_snowshoe', snowshoe));
            }
        }

        const subPrefix = SpamKitDetector.findDisposableSubdomain(cleanDom, rootDom, hasSelfMx10);
        if (subPrefix) {
            dnsIndicators.push(tr('info_kit_subdomain', { sub: subPrefix }));
        }

        if (dnsIndicators.length >= 2) {
            return {
                detected: true,
                indicators: dnsIndicators,
                info: tr('info_kit_detected', { indicators: dnsIndicators.join(' + ') })
            };
        }

        return {
            detected: false,
            indicators: dnsIndicators,
            info: dnsIndicators.length > 0
                ? tr('info_kit_single', { indicator: dnsIndicators[0] })
                : tr('info_kit_clean')
        };
    }

    static hasGeneratorDmarc(dmarcRes, cleanDom) {
        if (!dmarcRes || !dmarcRes.record || dmarcRes.policy !== 'none') return false;
        const dmarcClean = dmarcRes.record.toLowerCase();
        return dmarcClean.includes(`rua=mailto:postmaster@${cleanDom}`) &&
            dmarcClean.includes(`ruf=mailto:dmarc@${cleanDom}`);
    }

    static hasSelfMx10(mxRecordData, cleanDom) {
        const mxAnswers = (mxRecordData && Array.isArray(mxRecordData.Answer)) ? mxRecordData.Answer : [];
        return mxAnswers.length === 1 &&
            typeof mxAnswers[0].data === 'string' &&
            mxAnswers[0].data.trim().toLowerCase().replace(/\.$/, '') === `10 ${cleanDom}`;
    }

    static isRawIpSpfTemplate(cleanSpf) {
        return /^v=spf1\s+a\s+mx(?:\s+ip4:[0-9./]+)+\s+-all$/i.test(cleanSpf);
    }

    static findDuplicateARecordIp(aRecordIps, cleanSpf) {
        if (!Array.isArray(aRecordIps) || aRecordIps.length === 0) return null;
        const spfIps = (cleanSpf.match(/\bip4:(\d{1,3}(?:\.\d{1,3}){3})\b/g) || []).map(s => s.replace(/^ip4:/, ''));
        return aRecordIps.find(ip => spfIps.includes(ip)) || null;
    }

    static findSnowshoePrefix(cleanSpf) {
        if (!cleanSpf) return null;
        const ipMatches = cleanSpf.match(/\bip4:(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}\b/g) || [];
        const prefixCounts = {};
        for (const m of ipMatches) {
            const prefix = m.replace(/^ip4:/, '').split('.').slice(0, 3).join('.');
            prefixCounts[prefix] = (prefixCounts[prefix] || 0) + 1;
        }
        const matchPrefix = Object.keys(prefixCounts).find(p => prefixCounts[p] >= 2);
        return matchPrefix ? { count: prefixCounts[matchPrefix], prefix: matchPrefix } : null;
    }

    static findDisposableSubdomain(cleanDom, rootDom, hasSelfMx10) {
        if (!hasSelfMx10 || cleanDom === rootDom) return null;
        const commonSubdomains = new Set([
            'mail', 'www', 'smtp', 'mx', 'newsletter', 'news', 'info', 'service',
            'support', 'shop', 'billing', 'noreply', 'no-reply', 'bounce', 'em', 'email', 'mta'
        ]);
        const subPrefix = cleanDom.slice(0, cleanDom.length - rootDom.length - 1);
        return (subPrefix && !commonSubdomains.has(subPrefix)) ? subPrefix : null;
    }
}

/**
 * Orchestrates all 12 domain and email header validation checks and accumulates the total score.
 */
class DomainValidator {
    /**
     * @param {string} domain
     * @param {string[]|null} dkimSig
     * @param {object} settings
     * @param {object|null} headers
     * @param {string|null} senderEmail
     */
    constructor(domain, dkimSig, settings, headers = null, senderEmail = null) {
        this.domain = domain;
        this.dkimSig = dkimSig;
        this.settings = settings;
        this.cfg = settings.checks || DEFAULT_SETTINGS.checks;
        this.headers = headers;
        this.senderEmail = senderEmail;
        this.checks = {};
        this.score = 0;
        this.dns = null;
        this.spfRecord = null;
        this.dmarcRes = null;
    }

    /**
     * Runs the full validation pipeline and returns the score breakdown.
     * @returns {Promise<{ score: number, isSpam: boolean, checks: object, whitelisted?: boolean, blacklisted?: boolean, matchedRule?: string }>}
     */
    async validate() {
        const listResult = this.checkAccessLists();
        if (listResult) return listResult;

        const allowDoH = this.settings.enableDoHLookups === true;
        const allowRdap = this.settings.enableRdapLookups === true;

        if (allowDoH) {
            this.dns = await this.fetchBaseDns();

            const shouldStop = this.runDomainExists();
            if (shouldStop) {
                return {
                    score: this.score,
                    isSpam: this.score < this.settings.spamThreshold,
                    checks: this.checks
                };
            }

            this.runSyncCheck('dnssec', () => this.evalDnssec(), this.dns.hasDNSSEC);
            this.runSyncCheck('mx', () => this.evalMx(), this.dns.hasMXRecord);

            await this.runSpf();
            await this.runCheck('dkim', () => this.evalDkim());
            await this.runDmarc();
        } else {
            this.dns = {
                aRecordData: null,
                mxRecordData: null,
                isNxDomain: false,
                hasARecord: false,
                hasMXRecord: false,
                hasAAAARecord: false,
                domainExists: true,
                hasDNSSEC: false,
                aRecordIps: []
            };
            const dohOffInfo = tr('info_doh_optin_off');
            for (const key of ['domainExists', 'dnssec', 'mx', 'spf', 'dkim', 'dmarc']) {
                this.checks[key] = { enabled: false, passed: null, scoreDelta: 0, info: dohOffInfo };
            }
        }

        if (allowRdap) {
            await this.runCheck('domainAge', () => this.evalDomainAge());
        } else {
            this.checks.domainAge = { enabled: false, passed: null, scoreDelta: 0, info: tr('info_rdap_optin_off') };
        }

        if (allowDoH) {
            await this.runCheck('dnsbl', () => this.evalDnsbl());
        } else {
            this.checks.dnsbl = { enabled: false, passed: null, scoreDelta: 0, info: tr('info_doh_optin_off') };
        }

        // spfIpMatch still evaluates local Authentication-Results headers even without DoH
        this.runSyncCheck('spfIpMatch', () => this.evalSpfIpMatch());

        if (allowDoH) {
            this.runSyncCheck('spamKitFingerprint', () => this.evalSpamKit());
        } else {
            this.checks.spamKitFingerprint = { enabled: false, passed: null, scoreDelta: 0, info: tr('info_doh_optin_off') };
        }

        // headerAnomalies is always 100% local (zero network calls)
        this.runSyncCheck('headerAnomalies', () => this.evalHeaderAnomalies());

        if (allowDoH) {
            await this.runCheck('websiteDns', () => evaluateWebsiteDns(this.domain, this.dns.hasARecord, this.dns.hasAAAARecord));
        } else {
            this.checks.websiteDns = { enabled: false, passed: null, scoreDelta: 0, info: tr('info_doh_optin_off') };
        }

        return {
            score: this.score,
            isSpam: this.score < this.settings.spamThreshold,
            checks: this.checks
        };
    }

    checkAccessLists() {
        const whiteMatch = matchListRule(this.senderEmail, this.domain, this.settings.whitelist);
        if (whiteMatch) {
            console.log(`Sender ${this.senderEmail || this.domain} matched Whitelist rule: ${whiteMatch}`);
            this.checks.whitelist = {
                enabled: true,
                passed: true,
                scoreDelta: 0,
                info: tr('info_whitelisted', { rule: whiteMatch })
            };
            return {
                score: 0,
                isSpam: false,
                whitelisted: true,
                matchedRule: whiteMatch,
                checks: this.checks
            };
        }

        const blackMatch = matchListRule(this.senderEmail, this.domain, this.settings.blacklist);
        if (blackMatch) {
            console.log(`Sender ${this.senderEmail || this.domain} matched Blacklist rule: ${blackMatch}`);
            this.checks.blacklist = {
                enabled: true,
                passed: false,
                scoreDelta: -1000,
                info: tr('info_blacklisted', { rule: blackMatch })
            };
            return {
                score: -1000,
                isSpam: true,
                blacklisted: true,
                matchedRule: blackMatch,
                checks: this.checks
            };
        }
        return null;
    }

    async fetchBaseDns() {
        const [aRecordData, mxRecordData] = await Promise.all([
            getDNSEntry(this.domain, 'A', true),
            getDNSEntry(this.domain, 'MX', true)
        ]);
        const isNxDomain = (aRecordData && aRecordData.Status === 3) || (mxRecordData && mxRecordData.Status === 3);
        const hasARecord = Boolean(aRecordData && aRecordData.Status === 0 && Array.isArray(aRecordData.Answer) && aRecordData.Answer.length > 0);
        const hasMXRecord = Boolean(mxRecordData && mxRecordData.Status === 0 && Array.isArray(mxRecordData.Answer) && mxRecordData.Answer.length > 0);

        let hasAAAARecord = false;
        if (!isNxDomain && !hasARecord && !hasMXRecord) {
            const aaaaRecordData = await getDNSEntry(this.domain, 'AAAA', true);
            hasAAAARecord = Boolean(aaaaRecordData && aaaaRecordData.Status === 0 && Array.isArray(aaaaRecordData.Answer) && aaaaRecordData.Answer.length > 0);
        }

        const aRecordIps = (hasARecord && Array.isArray(aRecordData.Answer))
            ? aRecordData.Answer.filter(r => r.type === 1 && typeof r.data === 'string').map(r => r.data.trim())
            : [];

        return {
            aRecordData,
            mxRecordData,
            isNxDomain,
            hasARecord,
            hasMXRecord,
            hasAAAARecord,
            domainExists: !isNxDomain && (hasARecord || hasMXRecord || hasAAAARecord),
            hasDNSSEC: Boolean((aRecordData && aRecordData.AD === true) || (mxRecordData && mxRecordData.AD === true)),
            aRecordIps
        };
    }

    runSyncCheck(key, evaluator, disabledPassed = null) {
        const checkCfg = this.cfg[key];
        if (!checkCfg || !checkCfg.enabled) {
            this.checks[key] = { enabled: false, passed: disabledPassed, scoreDelta: 0, info: tr('status_disabled') };
            return;
        }
        const res = evaluator(checkCfg);
        const delta = res.delta !== undefined ? res.delta : (res.passed ? 0 : Number(checkCfg.score ?? 0));
        this.score += delta;
        this.checks[key] = {
            enabled: true,
            passed: res.passed,
            scoreDelta: delta,
            info: res.info
        };
    }

    async runCheck(key, asyncEvaluator, disabledPassed = null) {
        const checkCfg = this.cfg[key];
        if (!checkCfg || !checkCfg.enabled) {
            this.checks[key] = { enabled: false, passed: disabledPassed, scoreDelta: 0, info: tr('status_disabled') };
            return;
        }
        const res = await asyncEvaluator(checkCfg);
        const delta = res.delta !== undefined ? res.delta : (res.passed ? 0 : Number(checkCfg.score ?? 0));
        this.score += delta;
        this.checks[key] = {
            enabled: true,
            passed: res.passed,
            scoreDelta: delta,
            info: res.info
        };
    }

    runDomainExists() {
        const checkCfg = this.cfg.domainExists;
        const { domainExists, hasARecord, hasAAAARecord, hasMXRecord, isNxDomain } = this.dns;
        if (checkCfg && checkCfg.enabled) {
            const delta = domainExists ? 0 : Number(checkCfg.score ?? -100);
            this.score += delta;
            this.checks.domainExists = {
                enabled: true,
                passed: domainExists,
                scoreDelta: delta,
                info: domainExists
                    ? tr('info_dns_active', { records: [hasARecord ? 'A' : null, hasAAAARecord ? 'AAAA' : null, hasMXRecord ? 'MX' : null].filter(Boolean).join('/') })
                    : (isNxDomain ? tr('info_nxdomain') : tr('info_no_a_aaaa_mx'))
            };
            if (!domainExists && checkCfg.stopOnFail !== false) {
                console.log('The domain has no A/AAAA/MX record or does not exist:', this.domain);
                return true;
            }
        } else {
            this.checks.domainExists = { enabled: false, passed: domainExists, scoreDelta: 0, info: tr('status_disabled') };
        }
        return false;
    }

    evalDnssec() {
        const { hasDNSSEC } = this.dns;
        if (!hasDNSSEC) {
            console.log('The domain has no valid DNSSEC signature:', this.domain);
        }
        return {
            passed: hasDNSSEC,
            delta: hasDNSSEC ? 0 : Number(this.cfg.dnssec.score ?? -10),
            info: hasDNSSEC ? tr('info_dnssec_valid') : tr('info_dnssec_none')
        };
    }

    evalMx() {
        const { hasMXRecord, mxRecordData } = this.dns;
        if (!hasMXRecord) {
            console.log('The domain has no MX record:', this.domain);
        }
        return {
            passed: hasMXRecord,
            delta: hasMXRecord ? 0 : Number(this.cfg.mx.score ?? -20),
            info: hasMXRecord ? tr('info_mx_present', { count: mxRecordData.Answer.length }) : tr('info_mx_none')
        };
    }

    async runSpf() {
        const needSpf =
            (this.cfg.spf && this.cfg.spf.enabled) ||
            (this.cfg.spfIpMatch && this.cfg.spfIpMatch.enabled) ||
            (this.cfg.spamKitFingerprint && this.cfg.spamKitFingerprint.enabled);
        if (needSpf) {
            this.spfRecord = await getSPFRecord(this.domain);
        }
        this.runSyncCheck('spf', (checkCfg) => {
            const hasSPF = this.spfRecord != null;
            if (!hasSPF) {
                console.log('Invalid/NO SPF record for the domain:', this.domain);
            }
            return {
                passed: hasSPF,
                delta: hasSPF ? 0 : Number(checkCfg.score ?? -50),
                info: hasSPF ? this.spfRecord.replace(/"/g, '') : tr('info_spf_none')
            };
        });
    }

    async evalDkim() {
        const dkimInfo = getDKIMInfo(this.dkimSig);
        if (!dkimInfo || !dkimInfo.selector) {
            console.log('Missing DKIM signature or selector for the domain:', this.domain);
            return {
                passed: false,
                delta: Number(this.cfg.dkim.score ?? -20),
                info: tr('info_dkim_no_header')
            };
        }
        const dkimDomain = dkimInfo.domain || this.domain;
        const dkimRecord = await getDKIMRecord(dkimDomain, dkimInfo.selector);
        const hasDKIM = dkimRecord != null;
        if (!hasDKIM) {
            console.log('Invalid/NO DKIM record for the domain:', dkimDomain);
        }
        return {
            passed: hasDKIM,
            delta: hasDKIM ? 0 : Number(this.cfg.dkim.score ?? -20),
            info: hasDKIM
                ? tr('info_dkim_found', { query: `${dkimInfo.selector}._domainkey.${dkimDomain}` })
                : tr('info_dkim_missing', { query: `${dkimInfo.selector}._domainkey.${dkimDomain}` })
        };
    }

    async runDmarc() {
        const needDmarc =
            (this.cfg.dmarc && this.cfg.dmarc.enabled) ||
            (this.cfg.spamKitFingerprint && this.cfg.spamKitFingerprint.enabled);
        if (needDmarc) {
            this.dmarcRes = await getDMARCRecord(this.domain);
        }
        this.runSyncCheck('dmarc', (checkCfg) => {
            const penalizeNone = checkCfg.penalizeNone !== false;
            let passed = false;
            let info = tr('info_dmarc_none');

            if (this.dmarcRes && this.dmarcRes.record) {
                if (this.dmarcRes.policy === 'reject' || this.dmarcRes.policy === 'quarantine') {
                    passed = true;
                    info = tr('info_dmarc_active', { policy: this.dmarcRes.policy });
                } else if (this.dmarcRes.policy === 'none') {
                    passed = !penalizeNone;
                    info = penalizeNone ? tr('info_dmarc_p_none_penalized') : tr('info_dmarc_p_none_ok');
                } else {
                    passed = true;
                    info = tr('info_dmarc_present', { record: this.dmarcRes.record });
                }
            }
            return {
                passed,
                delta: passed ? 0 : Number(checkCfg.score ?? -20),
                info
            };
        });
    }

    async evalDomainAge() {
        const minAgeDays = Math.max(1, Number(this.cfg.domainAge.minAgeDays) || 90);
        const ageRes = await getDomainAgeRDAP(this.domain);
        if (!ageRes.available) {
            return {
                passed: true,
                delta: 0,
                info: tr('info_rdap_unavailable', { reason: ageRes.reason || tr('info_rdap_skipped') })
            };
        }
        const isOldEnough = ageRes.ageDays >= minAgeDays;
        const regDateShort = ageRes.regDate ? ageRes.regDate.slice(0, 10) : '';
        return {
            passed: isOldEnough,
            delta: isOldEnough ? 0 : Number(this.cfg.domainAge.score ?? -40),
            info: isOldEnough
                ? tr('info_age_ok', { days: ageRes.ageDays, date: regDateShort, min: minAgeDays })
                : tr('info_age_young', { days: ageRes.ageDays, date: regDateShort, min: minAgeDays })
        };
    }

    async evalDnsbl() {
        const senderIp = extractSenderIPFromHeaders(this.headers);
        const ipToCheck = senderIp || (this.dns.aRecordIps.length > 0 ? this.dns.aRecordIps[0] : null);
        const providers = (this.cfg.dnsbl && this.cfg.dnsbl.providers) || (DEFAULT_SETTINGS.checks.dnsbl && DEFAULT_SETTINGS.checks.dnsbl.providers);
        const activeProvidersCount = Object.values(providers || {}).filter(Boolean).length;
        if (activeProvidersCount === 0) {
            return { passed: true, delta: 0, info: tr('status_disabled') };
        }
        const minHits = Math.max(1, Number(this.cfg.dnsbl.minHits ?? 1));
        const blRes = await checkDNSBL(this.domain, ipToCheck, providers);
        const hitCount = blRes.lists.length;
        const passed = hitCount < minHits;

        let info;
        if (hitCount === 0) {
            info = ipToCheck ? tr('info_dnsbl_clean_ip', { ip: ipToCheck }) : tr('info_dnsbl_clean_dom');
        } else if (passed) {
            info = tr('info_dnsbl_below_min', { count: hitCount, min: minHits, lists: blRes.lists.join('; ') });
        } else {
            info = tr('info_dnsbl_listed', { lists: blRes.lists.join('; ') });
        }
        return {
            passed,
            delta: passed ? 0 : Number(this.cfg.dnsbl.score ?? -80),
            info
        };
    }

    evalSpfIpMatch() {
        const spfEval = evaluateSenderSPFFromHeadersAndDNS(this.headers, this.spfRecord, this.dns.aRecordIps);
        return {
            passed: spfEval.passed,
            delta: spfEval.passed ? 0 : Number(this.cfg.spfIpMatch.score ?? -40),
            info: spfEval.info
        };
    }

    evalSpamKit() {
        const kitEval = SpamKitDetector.evaluate(
            this.domain,
            this.dns.aRecordIps,
            this.dns.mxRecordData,
            this.spfRecord,
            this.dmarcRes
        );
        return {
            passed: !kitEval.detected,
            delta: !kitEval.detected ? 0 : Number(this.cfg.spamKitFingerprint.score ?? -80),
            info: kitEval.info
        };
    }

    evalHeaderAnomalies() {
        const haEval = HeaderAnomalyDetector.evaluate(this.headers, this.domain, this.cfg.headerAnomalies);
        return {
            passed: !haEval.detected,
            delta: haEval.delta,
            info: haEval.info
        };
    }
}
