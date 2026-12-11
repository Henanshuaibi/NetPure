package cn.netpure.app.probe;

import android.content.Context;

import cn.netpure.app.model.ScanModels;
import cn.netpure.app.scoring.ScoringEngine;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Coordinates the 2-stage concurrent scan pipeline with atomic cancellation guards.
 */
public final class ScanCoordinator {

    public interface Listener {
        void onProgress(int completedModules, int totalModules, String statusText, ScanModels.ScanReport partial);
        void onFinished(ScanModels.ScanReport finalReport);
    }

    private final ExecutorService coordinatorExec = Executors.newSingleThreadExecutor();
    private final ExecutorService workerPool = Executors.newFixedThreadPool(8);
    private final AtomicInteger activeRunId = new AtomicInteger(0);
    private volatile Future<?> currentTask;

    public int startScan(final Context ctx, final boolean resolveLocalIpv6, final Listener listener) {
        final int runId = activeRunId.incrementAndGet();
        if (currentTask != null) {
            currentTask.cancel(true);
        }

        currentTask = coordinatorExec.submit(() -> {
            final ScanModels.ScanReport report = new ScanModels.ScanReport();
            report.id = UUID.randomUUID().toString();
            report.timestampMs = System.currentTimeMillis();

            final int totalSteps = 6;
            final AtomicInteger completed = new AtomicInteger(0);

            if (!DeviceEnvProbe.hasActiveNetwork(ctx)) {
                report.offline = true;
                report.deviceEnv = DeviceEnvProbe.run(ctx, false, "");
                ScoringEngine.evaluate(report);
                if (activeRunId.get() == runId && listener != null) {
                    listener.onFinished(report);
                }
                return;
            }

            emitProgress(runId, listener, completed.get(), totalSteps, "正在并发探测出口 IP、DNS、延迟与 AI 端点...", report);

            Future<ScanModels.EgressResult> egressF = workerPool.submit(() -> {
                ScanModels.EgressResult er = EgressProbe.run(workerPool);
                report.egress = er;
                emitProgress(runId, listener, completed.incrementAndGet(), totalSteps, "已获取出口 IP，正在交叉检验...", report);
                return er;
            });

            Future<ScanModels.LatencyResult> latencyF = workerPool.submit(() -> {
                ScanModels.LatencyResult lr = LatencyProbe.run();
                report.latency = lr;
                emitProgress(runId, listener, completed.incrementAndGet(), totalSteps, "已完成隧道 HTTPS 延迟采样...", report);
                return lr;
            });

            Future<List<ScanModels.AiServiceResult>> aiF = workerPool.submit(() -> {
                List<ScanModels.AiServiceResult> list = AiCompatProbe.run(workerPool);
                report.aiServices = list;
                emitProgress(runId, listener, completed.incrementAndGet(), totalSteps, "已完成 Claude / GPT / Gemini 端点探测...", report);
                return list;
            });

            Future<ScanModels.DeviceEnvResult> devF = workerPool.submit(() -> {
                ScanModels.DeviceEnvResult de = DeviceEnvProbe.run(ctx, resolveLocalIpv6, "");
                report.deviceEnv = de;
                emitProgress(runId, listener, completed.incrementAndGet(), totalSteps, "已完成手机本机网卡与环境读取...", report);
                return de;
            });

            // Wait for Egress first so DNS & Purity know primary country/IP
            ScanModels.EgressResult egress = new ScanModels.EgressResult();
            try {
                egress = egressF.get();
            } catch (Exception ignored) {
            }
            if (activeRunId.get() != runId) return;

            final ScanModels.EgressResult finalEgress = egress;
            final String primaryCountry = finalEgress.countryCode;
            final String primaryIp = finalEgress.primaryIp;
            final boolean ipv6Only = "IPv6".equals(finalEgress.primaryIpType);

            Future<ScanModels.DnsResult> dnsF = workerPool.submit(() -> {
                ScanModels.DnsResult dr = DnsProbe.run(primaryCountry);
                report.dns = dr;
                emitProgress(runId, listener, completed.incrementAndGet(), totalSteps, "已完成 DNS 泄漏与 Fake-IP 体检...", report);
                return dr;
            });

            Future<ScanModels.PurityResult> purityF = workerPool.submit(() -> {
                ScanModels.PurityResult pr = PurityProbe.run(primaryIp, ipv6Only, finalEgress, workerPool, 5500);
                report.purity = pr;
                emitProgress(runId, listener, completed.incrementAndGet(), totalSteps, "已完成黑名单、PTR 与 RDAP 深度扫描...", report);
                return pr;
            });

            try { aiF.get(); } catch (Exception ignored) {}
            try { latencyF.get(); } catch (Exception ignored) {}
            try { devF.get(); } catch (Exception ignored) {}
            try { dnsF.get(); } catch (Exception ignored) {}
            try { purityF.get(); } catch (Exception ignored) {}

            if (activeRunId.get() != runId) return;

            // Re-evaluate device mismatch now that primaryCountry is finalized
            DeviceEnvProbe.evaluateMismatch(report.deviceEnv, primaryCountry);

            // Stage 2b: Probe deduplicated AI split-route IPs (max 2 extra IPs)
            Set<String> extraIps = new LinkedHashSet<>();
            for (ScanModels.AiServiceResult ai : report.aiServices) {
                if (!ai.traceIp.isEmpty() && !ai.traceIp.equals(primaryIp)) {
                    extraIps.add(ai.traceIp);
                }
            }
            if (!extraIps.isEmpty()) {
                emitProgress(runId, listener, totalSteps, totalSteps, "发现 AI 独立分流 IP，正在补充检测其纯净度...", report);
                Map<String, ScanModels.PurityResult> splitMap = new LinkedHashMap<>();
                int count = 0;
                for (String sip : extraIps) {
                    if (count >= 2) break;
                    count++;
                    splitMap.put(sip, PurityProbe.run(sip, sip.contains(":"), null, workerPool, 5000));
                }
                for (ScanModels.AiServiceResult ai : report.aiServices) {
                    if (!ai.traceIp.isEmpty() && splitMap.containsKey(ai.traceIp)) {
                        ai.splitPurity = splitMap.get(ai.traceIp);
                    }
                }
            }

            if (activeRunId.get() != runId) return;
            ScoringEngine.evaluate(report);

            if (activeRunId.get() == runId && listener != null) {
                listener.onFinished(report);
            }
        });

        return runId;
    }

    public void cancel() {
        activeRunId.incrementAndGet();
        if (currentTask != null) {
            currentTask.cancel(true);
        }
    }

    public void shutdown() {
        cancel();
        coordinatorExec.shutdownNow();
        workerPool.shutdownNow();
    }

    private void emitProgress(int runId, Listener listener, int done, int total, String msg, ScanModels.ScanReport partial) {
        if (activeRunId.get() == runId && listener != null) {
            listener.onProgress(Math.min(done, total), total, msg, partial);
        }
    }
}
