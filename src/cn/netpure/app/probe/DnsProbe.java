package cn.netpure.app.probe;

import cn.netpure.app.model.ScanModels;

import java.net.InetAddress;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * Probes authoritative DNS exit IP via edns.ip-api.com and checks local Fake-IP resolution.
 */
public final class DnsProbe {

    private static final List<String> PUBLIC_DNS_HINTS = Arrays.asList(
            "google", "cloudflare", "quad9", "opendns", "nextdns", "adguard"
    );

    private DnsProbe() {}

    public static ScanModels.DnsResult run(String primaryCountryCode) {
        ScanModels.DnsResult res;
        HttpUtil.Response r = HttpUtil.get("http://edns.ip-api.com/json", 5000, 6500, false);
        if (r.isOk()) {
            res = ProbeParsers.parseEdns(r.body, r.ttfbMs);
        } else {
            res = new ScanModels.DnsResult();
            res.latencyMs = r.ttfbMs;
            res.error = r.error.isEmpty() ? ("HTTP " + r.code) : r.error;
        }

        // Check local DNS resolver for Fake-IP mode
        for (String host : Arrays.asList("ipinfo.io", "cloudflare.com")) {
            try {
                InetAddress addr = InetAddress.getByName(host);
                String ip = addr.getHostAddress();
                if (ProbeParsers.isFakeIpAddress(ip)) {
                    res.fakeIpDetected = true;
                    res.fakeIpSample = ip + " (" + host + ")";
                    break;
                }
            } catch (Exception ignored) {
            }
        }

        classifyLeak(res, primaryCountryCode);
        return res;
    }

    public static void classifyLeak(ScanModels.DnsResult res, String primaryCountryCode) {
        if (!res.ednsOk) {
            res.leakStatus = "UNKNOWN";
            res.leakLabel = "DNS 探测失败";
            return;
        }
        String dnsCc = res.dnsCountryCode == null ? "" : res.dnsCountryCode.toUpperCase(Locale.US);
        String exitCc = primaryCountryCode == null ? "" : primaryCountryCode.toUpperCase(Locale.US);
        String geoLow = res.dnsGeo == null ? "" : res.dnsGeo.toLowerCase(Locale.US);

        if (exitCc.isEmpty() || dnsCc.isEmpty()) {
            res.leakStatus = "UNKNOWN";
            res.leakLabel = "已获取 DNS 出口（待对照地区）";
            return;
        }
        if (exitCc.equals(dnsCc)) {
            res.leakStatus = "CLEAN";
            res.leakLabel = "DNS 归属一致（无泄漏）";
            return;
        }
        for (String pub : PUBLIC_DNS_HINTS) {
            if (geoLow.contains(pub) && !"CN".equals(dnsCc)) {
                res.leakStatus = "PUBLIC_DNS";
                res.leakLabel = "使用公共 DNS（低风险跨区）";
                return;
            }
        }
        res.leakStatus = "LEAK";
        res.leakLabel = "检测到 DNS 跨区泄漏（" + dnsCc + " ≠ 出口 " + exitCc + "）";
    }
}
