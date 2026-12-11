package cn.netpure.app.probe;

import cn.netpure.app.model.ScanModels;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/**
 * Probes read-only public endpoints of Claude, ChatGPT/GPT, and Gemini in parallel
 * to detect actual split-routing egress, endpoint reachability, and geo-blocks.
 */
public final class AiCompatProbe {

    private AiCompatProbe() {}

    public static List<ScanModels.AiServiceResult> run(ExecutorService pool) {
        ScanModels.AiServiceResult claude = new ScanModels.AiServiceResult();
        claude.serviceName = "Claude";
        ScanModels.AiServiceResult gpt = new ScanModels.AiServiceResult();
        gpt.serviceName = "GPT";
        ScanModels.AiServiceResult gemini = new ScanModels.AiServiceResult();
        gemini.serviceName = "Gemini";

        List<Callable<Void>> tasks = new ArrayList<>();

        // Claude trace + API
        tasks.add(() -> {
            HttpUtil.Response r = HttpUtil.get("https://claude.ai/cdn-cgi/trace", 5000, 6000, false);
            claude.webHttpCode = r.code;
            claude.webLatencyMs = r.ttfbMs;
            claude.webReachable = r.isOk();
            if (r.isOk()) {
                ScanModels.EgressSourceResult parsed = ProbeParsers.parseCloudflareTrace(r.body, "claude.ai", r.ttfbMs);
                claude.traceIp = parsed.ip;
                claude.traceLoc = parsed.countryCode;
                claude.traceColo = parsed.colo;
            }
            return null;
        });
        tasks.add(() -> {
            HttpUtil.Response r = HttpUtil.get("https://api.anthropic.com/v1/messages", 5000, 6000, false);
            claude.apiHttpCode = r.code;
            claude.apiLatencyMs = r.ttfbMs;
            ProbeParsers.AiEndpointVerdict v = ProbeParsers.classifyAiEndpoint("Claude", r.code, r.body);
            claude.apiReachable = v.reachable;
            claude.geoBlockedByEndpoint = claude.geoBlockedByEndpoint || v.geoBlocked;
            claude.endpointNote = v.note;
            return null;
        });

        // ChatGPT trace + OpenAI API
        tasks.add(() -> {
            HttpUtil.Response r = HttpUtil.get("https://chatgpt.com/cdn-cgi/trace", 5000, 6000, false);
            gpt.webHttpCode = r.code;
            gpt.webLatencyMs = r.ttfbMs;
            gpt.webReachable = r.isOk();
            if (r.isOk()) {
                ScanModels.EgressSourceResult parsed = ProbeParsers.parseCloudflareTrace(r.body, "chatgpt.com", r.ttfbMs);
                gpt.traceIp = parsed.ip;
                gpt.traceLoc = parsed.countryCode;
                gpt.traceColo = parsed.colo;
            }
            return null;
        });
        tasks.add(() -> {
            HttpUtil.Response r = HttpUtil.get("https://api.openai.com/v1/models", 5000, 6000, false);
            gpt.apiHttpCode = r.code;
            gpt.apiLatencyMs = r.ttfbMs;
            ProbeParsers.AiEndpointVerdict v = ProbeParsers.classifyAiEndpoint("GPT", r.code, r.body);
            gpt.apiReachable = v.reachable;
            gpt.geoBlockedByEndpoint = gpt.geoBlockedByEndpoint || v.geoBlocked;
            gpt.endpointNote = v.note;
            return null;
        });

        // Gemini web + generativelanguage API
        tasks.add(() -> {
            HttpUtil.Response r = HttpUtil.get("https://gemini.google.com/app", 5000, 6000, false);
            gemini.webHttpCode = r.code;
            gemini.webLatencyMs = r.ttfbMs;
            gemini.webReachable = r.code >= 200 && r.code < 400;
            return null;
        });
        tasks.add(() -> {
            HttpUtil.Response r = HttpUtil.get("https://generativelanguage.googleapis.com/v1beta/models", 5000, 6000, false);
            gemini.apiHttpCode = r.code;
            gemini.apiLatencyMs = r.ttfbMs;
            ProbeParsers.AiEndpointVerdict v = ProbeParsers.classifyAiEndpoint("Gemini", r.code, r.body);
            gemini.apiReachable = v.reachable;
            gemini.geoBlockedByEndpoint = gemini.geoBlockedByEndpoint || v.geoBlocked;
            gemini.endpointNote = v.note;
            return null;
        });

        try {
            List<Future<Void>> futures = pool.invokeAll(tasks, 8, TimeUnit.SECONDS);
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

        return new ArrayList<>(Arrays.asList(claude, gpt, gemini));
    }
}
