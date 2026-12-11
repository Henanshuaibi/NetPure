import cn.netpure.app.model.ScanModels;
import cn.netpure.app.probe.AiCompatProbe;
import cn.netpure.app.probe.DnsProbe;
import cn.netpure.app.probe.EgressProbe;
import cn.netpure.app.probe.LatencyProbe;
import cn.netpure.app.probe.PurityProbe;
import cn.netpure.app.scoring.ScoringEngine;
import cn.netpure.app.storage.ReportFormatter;

import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class LiveProbeSmokeTest {
    public static void main(String[] args) {
        ExecutorService pool = Executors.newFixedThreadPool(8);
        try {
            ScanModels.ScanReport r = new ScanModels.ScanReport();
            r.id = UUID.randomUUID().toString();
            r.timestampMs = System.currentTimeMillis();
            r.nodeNote = "真机实网冒烟测试";

            r.egress = EgressProbe.run(pool);
            r.latency = LatencyProbe.run();
            r.aiServices = AiCompatProbe.run(pool);
            r.dns = DnsProbe.run(r.egress.countryCode);
            boolean ipv6Only = "IPv6".equals(r.egress.primaryIpType);
            r.purity = PurityProbe.run(r.egress.primaryIp, ipv6Only, r.egress, pool, 6000);

            ScoringEngine.evaluate(r);
            System.out.println(ReportFormatter.formatReport(r, false));

            if (r.egress.primaryIp.isEmpty()) {
                throw new AssertionError("Expected non-empty primaryIp on live run");
            }
            if (r.aiServices.size() != 3) {
                throw new AssertionError("Expected 3 AI service evaluations");
            }
            System.out.println("LIVE SMOKE TEST PASSED");
        } finally {
            pool.shutdownNow();
        }
    }
}
