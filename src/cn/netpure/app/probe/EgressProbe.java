package cn.netpure.app.probe;

import cn.netpure.app.model.ScanModels;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/**
 * Probes 4 international + 3 domestic + 1 IPv6 egress endpoints in parallel.
 */
public final class EgressProbe {

    private EgressProbe() {}

    public static ScanModels.EgressResult run(ExecutorService pool) {
        List<Callable<ScanModels.EgressSourceResult>> tasks = new ArrayList<>();

        tasks.add(() -> {
            HttpUtil.Response r = HttpUtil.get("https://1.1.1.1/cdn-cgi/trace", 5000, 6000, false);
            if (!r.isOk()) return fail("Cloudflare 1.1.1.1", "INTL", r);
            return ProbeParsers.parseCloudflareTrace(r.body, "Cloudflare 1.1.1.1", r.ttfbMs);
        });
        tasks.add(() -> {
            HttpUtil.Response r = HttpUtil.get("https://ipinfo.io/json", 5000, 6000, false);
            if (!r.isOk()) return fail("ipinfo.io", "INTL", r);
            return ProbeParsers.parseIpInfo(r.body, r.ttfbMs);
        });
        tasks.add(() -> {
            HttpUtil.Response r = HttpUtil.get("https://ipwho.is/", 5000, 6000, false);
            if (!r.isOk()) return fail("ipwho.is", "INTL", r);
            return ProbeParsers.parseIpWho(r.body, r.ttfbMs);
        });
        tasks.add(() -> {
            HttpUtil.Response r = HttpUtil.get("https://api.ipapi.is/", 5000, 6000, false);
            if (!r.isOk()) return fail("ipapi.is", "INTL", r);
            return ProbeParsers.parseIpApiIs(r.body, r.ttfbMs);
        });
        tasks.add(() -> {
            HttpUtil.Response r = HttpUtil.get("https://myip.ipip.net/json", 5000, 6000, false);
            if (!r.isOk()) return fail("myip.ipip.net", "CN", r);
            return ProbeParsers.parseIpipCn(r.body, r.ttfbMs);
        });
        tasks.add(() -> {
            HttpUtil.Response r = HttpUtil.get("https://api.bilibili.com/x/web-interface/zone", 5000, 6000, false);
            if (!r.isOk()) return fail("Bilibili Zone", "CN", r);
            return ProbeParsers.parseBilibiliZone(r.body, r.ttfbMs);
        });
        tasks.add(() -> {
            HttpUtil.Response r = HttpUtil.get("https://r.inews.qq.com/api/ip2city", 5000, 6000, false);
            if (!r.isOk()) return fail("腾讯 ip2city", "CN", r);
            return ProbeParsers.parseQqIp2City(r.body, r.ttfbMs);
        });
        tasks.add(() -> {
            HttpUtil.Response r = HttpUtil.get("https://api6.ipify.org?format=json", 3500, 4000, false);
            if (!r.isOk()) return fail("api6.ipify.org", "IPV6", r);
            return ProbeParsers.parseIpifyV6(r.body, r.ttfbMs);
        });

        List<ScanModels.EgressSourceResult> results = new ArrayList<>();
        try {
            List<Future<ScanModels.EgressSourceResult>> futures = pool.invokeAll(tasks, 8, TimeUnit.SECONDS);
            for (Future<ScanModels.EgressSourceResult> f : futures) {
                if (f.isDone() && !f.isCancelled()) {
                    try {
                        results.add(f.get());
                    } catch (Exception e) {
                        ScanModels.EgressSourceResult err = new ScanModels.EgressSourceResult();
                        err.sourceName = "Unknown";
                        err.error = e.getMessage();
                        results.add(err);
                    }
                }
            }
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }
        return ProbeParsers.aggregateEgress(results);
    }

    private static ScanModels.EgressSourceResult fail(String name, String group, HttpUtil.Response r) {
        ScanModels.EgressSourceResult s = new ScanModels.EgressSourceResult();
        s.sourceName = name;
        s.regionGroup = group;
        s.latencyMs = r.ttfbMs;
        s.error = r.error.isEmpty() ? ("HTTP " + r.code) : r.error;
        return s;
    }
}
