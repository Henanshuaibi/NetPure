package cn.netpure.app.ui;

import android.app.AlertDialog;
import android.content.Context;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.view.Gravity;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import cn.netpure.app.model.ScanModels;
import cn.netpure.app.storage.ReportFormatter;

/**
 * Side-by-side comparison modal comparing two ScanReports across all key purity,
 * latency, DNS leak, and AI compatibility metrics, highlighting the winner per row.
 */
public final class CompareDialog {

    private CompareDialog() {}

    public static void show(Context ctx, ScanModels.ScanReport a, ScanModels.ScanReport b) {
        float dp = ctx.getResources().getDisplayMetrics().density;
        ScrollView scroll = new ScrollView(ctx);
        scroll.setBackgroundColor(0xFF0B1120);

        LinearLayout root = new LinearLayout(ctx);
        root.setOrientation(LinearLayout.VERTICAL);
        int p = (int) (14 * dp);
        root.setPadding(p, p, p, p);

        String titleA = !a.nodeNote.isEmpty() ? a.nodeNote : safe(a.egress.primaryIp);
        String titleB = !b.nodeNote.isEmpty() ? b.nodeNote : safe(b.egress.primaryIp);

        addRow(ctx, root, "对比维度", "节点 A: " + titleA, "节点 B: " + titleB, 0, true, dp);

        int pPassA = a.riskChecksTotal > 0 ? (a.riskChecksPassed * 100 / a.riskChecksTotal) : -1;
        int pPassB = b.riskChecksTotal > 0 ? (b.riskChecksPassed * 100 / b.riskChecksTotal) : -1;
        addRow(ctx, root, "权威风控绿灯",
                a.riskChecksTotal > 0 ? a.riskChecksPassed + "/" + a.riskChecksTotal + " 绿" : "--",
                b.riskChecksTotal > 0 ? b.riskChecksPassed + "/" + b.riskChecksTotal + " 绿" : "--",
                Integer.compare(pPassA, pPassB), false, dp);

        addRow(ctx, root, "IP 事实属性", safe(a.nodeArchetype), safe(b.nodeArchetype), 0, false, dp);
        addRow(ctx, root, "出口地区",
                (a.egress.countryCode + " " + a.egress.city).trim(),
                (b.egress.countryCode + " " + b.egress.city).trim(),
                0, false, dp);

        int fA = a.purity.ippureOk ? a.purity.ippureFraudScore : 999;
        int fB = b.purity.ippureOk ? b.purity.ippureFraudScore : 999;
        addRow(ctx, root, "IPPure 欺诈分",
                a.purity.ippureOk ? a.purity.ippureFraudScore + "/100" : "--",
                b.purity.ippureOk ? b.purity.ippureFraudScore + "/100" : "--",
                Integer.compare(fB, fA), false, dp);

        int pcA = a.purity.proxyCheckOk ? a.purity.proxyCheckRisk : 999;
        int pcB = b.purity.proxyCheckOk ? b.purity.proxyCheckRisk : 999;
        addRow(ctx, root, "ProxyCheck 风险",
                a.purity.proxyCheckOk ? (a.purity.proxyCheckRisk + " (" + (a.purity.proxyCheckProxy ? "代理" : "干净") + ")") : "--",
                b.purity.proxyCheckOk ? (b.purity.proxyCheckRisk + " (" + (b.purity.proxyCheckProxy ? "代理" : "干净") + ")") : "--",
                Integer.compare(pcB, pcA), false, dp);

        addRow(ctx, root, "活跃设备(IP/段)",
                a.purity.proxyCheckOk ? a.purity.proxyCheckDevicesIp + "/" + a.purity.proxyCheckDevicesSubnet : "--",
                b.purity.proxyCheckOk ? b.purity.proxyCheckDevicesIp + "/" + b.purity.proxyCheckDevicesSubnet : "--",
                Integer.compare(b.purity.proxyCheckDevicesSubnet, a.purity.proxyCheckDevicesSubnet), false, dp);

        addRow(ctx, root, "Blackbox",
                a.purity.blackboxOk ? (a.purity.blackboxFlagged ? "Y (命中)" : "N (干净)") : "--",
                b.purity.blackboxOk ? (b.purity.blackboxFlagged ? "Y (命中)" : "N (干净)") : "--",
                Boolean.compare(b.purity.blackboxFlagged, a.purity.blackboxFlagged), false, dp);

        addRow(ctx, root, "StopForumSpam",
                a.purity.sfsOk ? (a.purity.sfsAppears ? "频次 " + a.purity.sfsFrequency : "0 命中") : "--",
                b.purity.sfsOk ? (b.purity.sfsAppears ? "频次 " + b.purity.sfsFrequency : "0 命中") : "--",
                Integer.compare(b.purity.sfsFrequency, a.purity.sfsFrequency), false, dp);

        addRow(ctx, root, "Google 实测",
                a.purity.googleCheckOk ? (a.purity.googleBlocked ? "429拦截" : "放行") : "--",
                b.purity.googleCheckOk ? (b.purity.googleBlocked ? "429拦截" : "放行") : "--",
                Boolean.compare(b.purity.googleBlocked, a.purity.googleBlocked), false, dp);

        addRow(ctx, root, "DNSBL 命中",
                a.purity.dnsblHits + "/" + a.purity.dnsblChecked,
                b.purity.dnsblHits + "/" + b.purity.dnsblChecked,
                Integer.compare(b.purity.dnsblHits, a.purity.dnsblHits), false, dp);

        addRow(ctx, root, "DNS 泄漏",
                safe(a.dns.leakLabel),
                safe(b.dns.leakLabel),
                Integer.compare(dnsRank(a.dns.leakStatus), dnsRank(b.dns.leakStatus)), false, dp);

        long latA = a.latency.avgMs > 0 ? a.latency.avgMs : Long.MAX_VALUE;
        long latB = b.latency.avgMs > 0 ? b.latency.avgMs : Long.MAX_VALUE;
        addRow(ctx, root, "平均延迟/抖动",
                a.latency.avgMs + "ms / ±" + a.latency.jitterMs + "ms",
                b.latency.avgMs + "ms / ±" + b.latency.jitterMs + "ms",
                Long.compare(latB, latA), false, dp);

        compareAi(ctx, root, a, b, "Claude", dp);
        compareAi(ctx, root, a, b, "GPT", dp);
        compareAi(ctx, root, a, b, "Gemini", dp);

        scroll.addView(root);

        new AlertDialog.Builder(ctx, android.R.style.Theme_Material_Dialog_Alert)
                .setTitle("双节点深度对比")
                .setView(scroll)
                .setPositiveButton("关闭", null)
                .show();
    }

    private static void compareAi(Context ctx, LinearLayout root, ScanModels.ScanReport a,
                                  ScanModels.ScanReport b, String name, float dp) {
        ScanModels.AiServiceResult aiA = findAi(a, name);
        ScanModels.AiServiceResult aiB = findAi(b, name);
        int scA = aiA == null ? -1 : aiA.score;
        int scB = aiB == null ? -1 : aiB.score;
        String txtA = aiA == null ? "--" : (aiA.statusBadge + (aiA.apiLatencyMs > 0 ? " · " + aiA.apiLatencyMs + "ms" : ""));
        String txtB = aiB == null ? "--" : (aiB.statusBadge + (aiB.apiLatencyMs > 0 ? " · " + aiB.apiLatencyMs + "ms" : ""));
        addRow(ctx, root, name + " 实测", txtA, txtB, Integer.compare(scA, scB), false, dp);
    }

    private static ScanModels.AiServiceResult findAi(ScanModels.ScanReport r, String name) {
        for (ScanModels.AiServiceResult ai : r.aiServices) {
            if (name.equalsIgnoreCase(ai.serviceName)) {
                return ai;
            }
        }
        return null;
    }

    private static int riskRank(String level) {
        if ("LOW".equals(level)) return 1;
        if ("MED".equals(level)) return 2;
        if ("HIGH".equals(level)) return 3;
        return 4;
    }

    private static int dnsRank(String status) {
        if ("CLEAN".equals(status)) return 3;
        if ("PUBLIC_DNS".equals(status)) return 2;
        if ("UNKNOWN".equals(status)) return 1;
        return 0;
    }

    private static void addRow(Context ctx, LinearLayout root, String label, String valA, String valB,
                               int winner, boolean header, float dp) {
        LinearLayout row = new LinearLayout(ctx);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(header ? 0xFF1E293B : 0xFF111827);
        bg.setCornerRadius(8 * dp);
        bg.setStroke((int) Math.max(1, dp), 0xFF1F2937);
        row.setBackground(bg);
        int pad = (int) (8 * dp);
        row.setPadding(pad, pad, pad, pad);

        LinearLayout.LayoutParams rowLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        rowLp.bottomMargin = (int) (6 * dp);
        row.setLayoutParams(rowLp);

        TextView tvLabel = makeCell(ctx, label, 0.9f, header ? 0xFF38BDF8 : 0xFF94A3B8, header);
        TextView tvA = makeCell(ctx, valA, 1.2f, header ? 0xFFF8FAFC : (winner > 0 ? 0xFF10B981 : 0xFFF8FAFC), header || winner > 0);
        TextView tvB = makeCell(ctx, valB, 1.2f, header ? 0xFFF8FAFC : (winner < 0 ? 0xFF10B981 : 0xFFF8FAFC), header || winner < 0);

        row.addView(tvLabel);
        row.addView(tvA);
        row.addView(tvB);
        root.addView(row);
    }

    private static TextView makeCell(Context ctx, String text, float weight, int color, boolean bold) {
        TextView tv = new TextView(ctx);
        tv.setText(text);
        tv.setTextSize(12f);
        tv.setTextColor(color);
        if (bold) {
            tv.setTypeface(Typeface.DEFAULT_BOLD);
        }
        tv.setPadding(4, 2, 4, 2);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, weight);
        tv.setLayoutParams(lp);
        return tv;
    }

    private static String safe(String s) {
        return (s == null || s.trim().isEmpty()) ? "--" : s;
    }
}
