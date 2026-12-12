package cn.netpure.app.probe;

import cn.netpure.app.model.ScanModels;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/**
 * Probes IP purity: ip-api flags, DoH PTR reverse lookup, RDAP, 5 public DNSBLs,
 * VPS PTR keywords, and Company-vs-ASN deviation.
 */
public final class PurityProbe {

    private static final Map<String, String> DNSBL_ZONES = buildZones();

    private PurityProbe() {}

    private static Map<String, String> buildZones() {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("bl.spamcop.net", "SpamCop");
        m.put("b.barracudacentral.org", "Barracuda");
        m.put("dnsbl-1.uceprotect.net", "UCEPROTECT L1");
        m.put("all.s5h.net", "S5H");
        m.put("dnsbl.dronebl.org", "DroneBL");
        return m;
    }

    public static ScanModels.PurityResult run(String targetIp, boolean ipv6Only,
                                              ScanModels.EgressResult egressHint,
                                              ExecutorService pool, int timeoutMs) {
        ScanModels.PurityResult res = new ScanModels.PurityResult();
        if (targetIp == null || targetIp.trim().isEmpty()) {
            return res;
        }
        res.targetIp = targetIp.trim();
        res.skippedIpv6Only = ipv6Only || res.targetIp.contains(":");

        boolean isPrimaryExit = (egressHint != null && res.targetIp.equals(egressHint.primaryIp));
        if (isPrimaryExit) {
            res.companyName = egressHint.company;
            if (!egressHint.hostname.isEmpty()) {
                res.ptrHostname = egressHint.hostname;
            }
            if (!egressHint.asn.isEmpty()) {
                res.asn = egressHint.asn;
            }
        }

        List<Callable<Void>> tasks = new ArrayList<>();

        // 1. ip-api.com attributes
        tasks.add(() -> {
            HttpUtil.Response r = HttpUtil.get(
                    "http://ip-api.com/json/" + res.targetIp
                            + "?lang=zh-CN&fields=status,country,countryCode,regionName,city,isp,org,as,asname,reverse,mobile,proxy,hosting,query",
                    timeoutMs, timeoutMs, false);
            if (r.isOk()) {
                ProbeParsers.parseIpApiFields(r.body, res);
            }
            return null;
        });

        // 2. ProxyCheck v2 (VPN/Proxy/Risk 0-100 & active devices count)
        tasks.add(() -> {
            HttpUtil.Response r = HttpUtil.get(
                    "https://proxycheck.io/v2/" + res.targetIp + "?vpn=1&asn=1&risk=1",
                    timeoutMs, timeoutMs, false);
            if (r.isOk()) {
                ProbeParsers.parseProxyCheck(r.body, res.targetIp, res);
            }
            return null;
        });

        // 3. IPInfo Blackbox public proxy/abuse flag
        tasks.add(() -> {
            HttpUtil.Response r = HttpUtil.get(
                    "https://blackbox.ipinfo.app/lookup/" + res.targetIp,
                    timeoutMs, timeoutMs, false);
            if (r.isOk()) {
                ProbeParsers.parseBlackbox(r.body, res);
            }
            return null;
        });

        // 4. StopForumSpam public web-abuse frequency
        tasks.add(() -> {
            HttpUtil.Response r = HttpUtil.get(
                    "https://api.stopforumspam.org/api?ip=" + res.targetIp + "&json",
                    timeoutMs, timeoutMs, false);
            if (r.isOk()) {
                ProbeParsers.parseStopForumSpam(r.body, res);
            }
            return null;
        });

        // 5. Primary exit live probes: IPPure fraudScore + Google Search 429/Sorry risk probe
        if (isPrimaryExit) {
            tasks.add(() -> {
                HttpUtil.Response r = HttpUtil.get("https://my.ippure.com/v1/info", timeoutMs, timeoutMs, false);
                if (r.isOk()) {
                    ProbeParsers.parseIpPure(r.body, res);
                }
                return null;
            });
            tasks.add(() -> {
                HttpUtil.Response r = HttpUtil.getNoRedirect(
                        "https://www.google.com/search?q=netpure+test",
                        timeoutMs, timeoutMs,
                        "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/126.0 Mobile Safari/537.36");
                if (r.code > 0) {
                    ProbeParsers.classifyGoogleSearchRisk(r.code, r.finalUrl, r.body, res);
                }
                return null;
            });
        }

        // 6. RDAP authoritative allocation
        tasks.add(() -> {
            HttpUtil.Response r = HttpUtil.get("https://rdap.org/ip/" + res.targetIp, timeoutMs, timeoutMs, false);
            if (r.isOk()) {
                ProbeParsers.parseRdap(r.body, res);
            }
            return null;
        });

        // 3. IPv4-only PTR & 5 DNSBL checks via dns.google DoH
        final String rev = ProbeParsers.reverseIpv4(res.targetIp);
        if (!res.skippedIpv6Only && rev != null) {
            tasks.add(() -> {
                HttpUtil.Response r = HttpUtil.get(
                        "https://dns.google/resolve?name=" + rev + ".in-addr.arpa&type=PTR",
                        timeoutMs, timeoutMs, false);
                if (r.isOk()) {
                    String ptr = ProbeParsers.parseDohPtr(r.body);
                    if (!ptr.isEmpty()) {
                        res.ptrHostname = ptr;
                        res.hasAnyCoreEvidence = true;
                    }
                }
                return null;
            });

            for (Map.Entry<String, String> entry : DNSBL_ZONES.entrySet()) {
                final String zone = entry.getKey();
                final String label = entry.getValue();
                final ScanModels.DnsblItem slot = new ScanModels.DnsblItem();
                slot.zone = zone;
                slot.label = label;
                res.dnsblItems.add(slot);

                tasks.add(() -> {
                    HttpUtil.Response r = HttpUtil.get(
                            "https://dns.google/resolve?name=" + rev + "." + zone + "&type=A",
                            timeoutMs, timeoutMs, false);
                    if (r.isOk()) {
                        ScanModels.DnsblItem parsed = ProbeParsers.parseDohDnsbl(r.body, zone, label, r.ttfbMs);
                        slot.status = parsed.status;
                        slot.answer = parsed.answer;
                        slot.latencyMs = parsed.latencyMs;
                    } else {
                        slot.status = "UNKNOWN";
                        slot.latencyMs = r.ttfbMs;
                    }
                    return null;
                });
            }
        }

        try {
            List<Future<Void>> futures = pool.invokeAll(tasks, timeoutMs + 1500L, TimeUnit.MILLISECONDS);
            for (Future<Void> f : futures) {
                if (f.isDone() && !f.isCancelled()) {
                    try {
                        f.get();
                    } catch (Exception ignored) {
                    }
                }
            }
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }

        // Summarize DNSBL results
        int checked = 0;
        int hits = 0;
        for (ScanModels.DnsblItem b : res.dnsblItems) {
            if (!"UNKNOWN".equals(b.status)) {
                checked++;
                res.hasAnyCoreEvidence = true;
            }
            if ("LISTED".equals(b.status)) {
                hits++;
            }
        }
        res.dnsblChecked = checked;
        res.dnsblHits = hits;

        // Disguised VPS indicators
        if (!res.ptrHostname.isEmpty()) {
            res.matchedPtrKeywords.addAll(ProbeParsers.matchVpsPtrKeywords(res.ptrHostname));
        }
        if (!res.companyName.isEmpty()) {
            res.companyAsnMismatch = ProbeParsers.isCompanyAsnMismatch(
                    res.companyName,
                    res.asn + " " + res.org,
                    res.isp);
        }
        return res;
    }
}
