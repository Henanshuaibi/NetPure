package cn.netpure.app.probe;

import cn.netpure.app.model.ScanModels;

/**
 * Measures real HTTPS TTFB across 3 fresh connections (no Keep-Alive reuse)
 * to avoid Android TUN fake local TCP handshake latency.
 */
public final class LatencyProbe {

    private LatencyProbe() {}

    public static ScanModels.LatencyResult run() {
        ScanModels.LatencyResult res = new ScanModels.LatencyResult();
        res.totalCount = 3;

        long min = Long.MAX_VALUE;
        long max = 0;
        long sum = 0;
        int okCount = 0;
        int fails = 0;

        for (int i = 1; i <= 3; i++) {
            HttpUtil.Response r = HttpUtil.get("https://1.1.1.1/cdn-cgi/trace", 5000, 6000, true);
            ScanModels.LatencySample sample = new ScanModels.LatencySample();
            sample.index = i;
            if (r.isOk()) {
                sample.success = true;
                sample.ttfbMs = r.ttfbMs;
                ScanModels.EgressSourceResult parsed = ProbeParsers.parseCloudflareTrace(r.body, "CF", r.ttfbMs);
                sample.colo = parsed.colo;
                if (res.colo.isEmpty() && !parsed.colo.isEmpty()) {
                    res.colo = parsed.colo;
                }
                okCount++;
                sum += r.ttfbMs;
                if (r.ttfbMs < min) min = r.ttfbMs;
                if (r.ttfbMs > max) max = r.ttfbMs;
            } else {
                sample.success = false;
                sample.ttfbMs = r.ttfbMs;
                sample.error = r.error.isEmpty() ? ("HTTP " + r.code) : r.error;
                fails++;
            }
            res.samples.add(sample);
            if (i < 3) {
                try {
                    Thread.sleep(200);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }

        res.failCount = fails;
        if (okCount > 0) {
            res.minMs = min;
            res.maxMs = max;
            res.avgMs = sum / okCount;
            res.jitterMs = Math.max(0L, max - min);
            if (res.avgMs < 350 && fails == 0) {
                res.ratingLabel = "优秀";
            } else if (res.avgMs < 800 && fails == 0) {
                res.ratingLabel = "良好";
            } else if (res.avgMs <= 1500 && fails == 0) {
                res.ratingLabel = "偏慢";
            } else {
                res.ratingLabel = "较差";
            }
        } else {
            res.ratingLabel = "全部超时";
        }
        return res;
    }
}
