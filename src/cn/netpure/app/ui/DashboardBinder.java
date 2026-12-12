package cn.netpure.app.ui;

import android.app.AlertDialog;
import android.content.Context;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;

import cn.netpure.app.model.ScanModels;
import cn.netpure.app.storage.ReportFormatter;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/**
 * Builds and updates the native Android dark-theme deep report dashboard.
 */
public final class DashboardBinder {

    public interface Actions {
        void onStartOrCancelScan();
        void onEditNote();
        void onOpenHistory();
        void onShare();
        void onToggleLocalIpv6(boolean enabled);
    }

    private final Context ctx;
    private final float dp;
    private final Actions actions;

    public final LinearLayout rootContainer;
    public final LinearLayout headerBar;
    public final ScrollView scrollView;

    private ScoreRingView scoreRing;
    private TextView gradeTv;
    private TextView archetypeTv;
    private TextView riskBadgeTv;
    private TextView completenessTv;
    private TextView ipSummaryTv;
    private TextView asnPtrTv;
    private TextView noteChipTv;
    private Button scanBtn;
    private ProgressBar progressBar;
    private TextView statusTv;

    private LinearLayout aiRowLayout;
    private LinearLayout diagListLayout;
    private TextView toggleAllBtn;
    private Switch localV6Switch;

    private final List<ExpandableCard> moduleCards = new ArrayList<>();
    private ExpandableCard purityCard;
    private ExpandableCard dnsCard;
    private ExpandableCard egressCard;
    private ExpandableCard latencyCard;
    private ExpandableCard deviceCard;
    private ExpandableCard aiDetailCard;
    private boolean allExpanded = false;

    private static final class ExpandableCard {
        final LinearLayout card;
        final TextView badgeTv;
        final TextView summaryTv;
        final LinearLayout detailBox;
        final TextView expandHintTv;
        boolean expanded;

        ExpandableCard(LinearLayout card, TextView badgeTv, TextView summaryTv,
                       LinearLayout detailBox, TextView expandHintTv) {
            this.card = card;
            this.badgeTv = badgeTv;
            this.summaryTv = summaryTv;
            this.detailBox = detailBox;
            this.expandHintTv = expandHintTv;
        }

        void setExpanded(boolean exp) {
            this.expanded = exp;
            detailBox.setVisibility(exp ? View.VISIBLE : View.GONE);
            expandHintTv.setText(exp ? "▲ 收起明细" : "▼ 展开全部明细");
        }
    }

    public DashboardBinder(Context ctx, boolean initialResolveLocalV6, Actions actions) {
        this.ctx = ctx;
        this.dp = ctx.getResources().getDisplayMetrics().density;
        this.actions = actions;

        rootContainer = new LinearLayout(ctx);
        rootContainer.setOrientation(LinearLayout.VERTICAL);
        rootContainer.setBackgroundColor(0xFF0B1120);

        headerBar = buildHeaderBar();
        rootContainer.addView(headerBar);

        scrollView = new ScrollView(ctx);
        scrollView.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));

        LinearLayout content = new LinearLayout(ctx);
        content.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(14);
        content.setPadding(pad, dp(8), pad, dp(24));

        content.addView(buildHeroCard());
        content.addView(buildAiSectionCard());
        content.addView(buildDiagnosisCard());
        content.addView(buildControlBar(initialResolveLocalV6));

        purityCard = addModuleCard(content, "IP 纯净度、风控欺诈分与共享风险");
        dnsCard = addModuleCard(content, "DNS 泄漏与 Fake-IP 体检");
        egressCard = addModuleCard(content, "多源出口与分流一致性");
        latencyCard = addModuleCard(content, "延迟、抖动与连接稳定性");
        deviceCard = addModuleCard(content, "手机端侧环境参考（不扣网络分）");
        aiDetailCard = addModuleCard(content, "AI 端点技术参数明细");

        scrollView.addView(content);
        rootContainer.addView(scrollView);
    }

    private LinearLayout buildHeaderBar() {
        LinearLayout bar = new LinearLayout(ctx);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setBackgroundColor(0xFF0F172A);
        bar.setPadding(dp(14), dp(12), dp(14), dp(12));

        TextView title = new TextView(ctx);
        title.setText("NetPure 净脉");
        title.setTextColor(0xFFF8FAFC);
        title.setTextSize(19f);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        bar.addView(title);

        bar.addView(makeTopPill("备注", v -> actions.onEditNote()));
        bar.addView(makeTopPill("历史", v -> actions.onOpenHistory()));
        bar.addView(makeTopPill("分享", v -> actions.onShare()));
        return bar;
    }

    private TextView makeTopPill(String text, View.OnClickListener listener) {
        TextView tv = new TextView(ctx);
        tv.setText(text);
        tv.setTextColor(0xFF38BDF8);
        tv.setTextSize(12.5f);
        tv.setTypeface(Typeface.DEFAULT_BOLD);
        tv.setBackground(roundBox(0xFF1E293B, 0xFF334155, 14));
        tv.setPadding(dp(11), dp(6), dp(11), dp(6));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.leftMargin = dp(6);
        tv.setLayoutParams(lp);
        tv.setOnClickListener(listener);
        return tv;
    }

    private LinearLayout buildHeroCard() {
        LinearLayout card = makeCardBox();

        LinearLayout topRow = new LinearLayout(ctx);
        topRow.setOrientation(LinearLayout.HORIZONTAL);
        topRow.setGravity(Gravity.CENTER_VERTICAL);

        scoreRing = new ScoreRingView(ctx);
        scoreRing.setLayoutParams(new LinearLayout.LayoutParams(dp(112), dp(112)));
        topRow.addView(scoreRing);

        LinearLayout right = new LinearLayout(ctx);
        right.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        rlp.leftMargin = dp(12);
        right.setLayoutParams(rlp);

        gradeTv = new TextView(ctx);
        gradeTv.setText("准备就绪");
        gradeTv.setTextColor(0xFFF8FAFC);
        gradeTv.setTextSize(18f);
        gradeTv.setTypeface(Typeface.DEFAULT_BOLD);
        right.addView(gradeTv);

        archetypeTv = new TextView(ctx);
        archetypeTv.setText("点击下方按钮执行六维深度体检");
        archetypeTv.setTextColor(0xFF94A3B8);
        archetypeTv.setTextSize(12.5f);
        archetypeTv.setPadding(0, dp(3), 0, dp(6));
        right.addView(archetypeTv);

        LinearLayout badges = new LinearLayout(ctx);
        badges.setOrientation(LinearLayout.HORIZONTAL);
        riskBadgeTv = makeBadge("风险: 待测", 0xFF334155, 0xFFF8FAFC);
        completenessTv = makeBadge("完整度: --", 0xFF1E293B, 0xFF94A3B8);
        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        clp.leftMargin = dp(6);
        completenessTv.setLayoutParams(clp);
        badges.addView(riskBadgeTv);
        badges.addView(completenessTv);
        right.addView(badges);

        topRow.addView(right);
        card.addView(topRow);

        ipSummaryTv = new TextView(ctx);
        ipSummaryTv.setText("出口 IP: --");
        ipSummaryTv.setTextColor(0xFFE2E8F0);
        ipSummaryTv.setTextSize(13.5f);
        ipSummaryTv.setTypeface(Typeface.DEFAULT_BOLD);
        ipSummaryTv.setPadding(0, dp(10), 0, dp(2));
        card.addView(ipSummaryTv);

        asnPtrTv = new TextView(ctx);
        asnPtrTv.setText("ASN / PTR: 等待扫描");
        asnPtrTv.setTextColor(0xFF94A3B8);
        asnPtrTv.setTextSize(12f);
        card.addView(asnPtrTv);

        noteChipTv = new TextView(ctx);
        noteChipTv.setText("节点备注：未命名（点击编辑）");
        noteChipTv.setTextColor(0xFF38BDF8);
        noteChipTv.setTextSize(12f);
        noteChipTv.setPadding(0, dp(6), 0, dp(10));
        noteChipTv.setOnClickListener(v -> actions.onEditNote());
        card.addView(noteChipTv);

        scanBtn = new Button(ctx);
        scanBtn.setText("⚡ 开始一键深度体检");
        scanBtn.setTextColor(0xFF0B1120);
        scanBtn.setTextSize(15f);
        scanBtn.setTypeface(Typeface.DEFAULT_BOLD);
        scanBtn.setAllCaps(false);
        scanBtn.setBackground(roundBox(0xFF38BDF8, 0xFF38BDF8, 12));
        scanBtn.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(46)));
        scanBtn.setOnClickListener(v -> actions.onStartOrCancelScan());
        card.addView(scanBtn);

        progressBar = new ProgressBar(ctx, null, android.R.attr.progressBarStyleHorizontal);
        progressBar.setMax(100);
        progressBar.setProgress(0);
        progressBar.setVisibility(View.GONE);
        LinearLayout.LayoutParams plp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(6));
        plp.topMargin = dp(10);
        progressBar.setLayoutParams(plp);
        card.addView(progressBar);

        statusTv = new TextView(ctx);
        statusTv.setTextColor(0xFF94A3B8);
        statusTv.setTextSize(11.5f);
        statusTv.setPadding(0, dp(6), 0, 0);
        statusTv.setVisibility(View.GONE);
        card.addView(statusTv);

        return card;
    }

    private LinearLayout buildAiSectionCard() {
        LinearLayout card = makeCardBox();
        TextView title = new TextView(ctx);
        title.setText("Claude / GPT / Gemini 实时端点检测（点卡片看详情）");
        title.setTextColor(0xFFF8FAFC);
        title.setTextSize(14f);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setPadding(0, 0, 0, dp(10));
        card.addView(title);

        aiRowLayout = new LinearLayout(ctx);
        aiRowLayout.setOrientation(LinearLayout.HORIZONTAL);
        card.addView(aiRowLayout);

        renderEmptyAiRow();
        return card;
    }

    private void renderEmptyAiRow() {
        aiRowLayout.removeAllViews();
        String[] names = {"Claude", "GPT", "Gemini"};
        for (int i = 0; i < names.length; i++) {
            LinearLayout col = makeAiTile(names[i], "--", "待检测", "", 0xFF64748B, i > 0);
            aiRowLayout.addView(col);
        }
    }

    private LinearLayout makeAiTile(String name, String scoreText, String rating, String sub, int color, boolean leftMargin) {
        LinearLayout col = new LinearLayout(ctx);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setGravity(Gravity.CENTER_HORIZONTAL);
        col.setBackground(roundBox(0xFF0F172A, 0xFF1E293B, 10));
        col.setPadding(dp(8), dp(10), dp(8), dp(10));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        if (leftMargin) lp.leftMargin = dp(8);
        col.setLayoutParams(lp);

        TextView tvName = new TextView(ctx);
        tvName.setText(name);
        tvName.setTextColor(0xFFCBD5E1);
        tvName.setTextSize(12.5f);
        tvName.setTypeface(Typeface.DEFAULT_BOLD);

        TextView tvScore = new TextView(ctx);
        tvScore.setText(scoreText);
        tvScore.setTextColor(color);
        tvScore.setTextSize(15.5f);
        tvScore.setTypeface(Typeface.DEFAULT_BOLD);
        tvScore.setMaxLines(1);
        tvScore.setEllipsize(TextUtils.TruncateAt.END);
        tvScore.setPadding(0, dp(4), 0, dp(3));

        TextView tvRate = new TextView(ctx);
        tvRate.setText(rating);
        tvRate.setTextColor(color);
        tvRate.setTextSize(11.5f);

        TextView tvSub = new TextView(ctx);
        tvSub.setText(sub.isEmpty() ? " " : sub);
        tvSub.setTextColor(0xFF94A3B8);
        tvSub.setTextSize(10.5f);
        tvSub.setMaxLines(1);
        tvSub.setEllipsize(TextUtils.TruncateAt.END);

        col.addView(tvName);
        col.addView(tvScore);
        col.addView(tvRate);
        col.addView(tvSub);
        return col;
    }

    private LinearLayout buildDiagnosisCard() {
        LinearLayout card = makeCardBox();
        TextView title = new TextView(ctx);
        title.setText("深度综合研判");
        title.setTextColor(0xFFF8FAFC);
        title.setTextSize(14f);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setPadding(0, 0, 0, dp(8));
        card.addView(title);

        diagListLayout = new LinearLayout(ctx);
        diagListLayout.setOrientation(LinearLayout.VERTICAL);
        TextView empty = new TextView(ctx);
        empty.setText("扫描完成后将自动提炼高/中/低风险预警与节点定位。");
        empty.setTextColor(0xFF94A3B8);
        empty.setTextSize(12.5f);
        diagListLayout.addView(empty);
        card.addView(diagListLayout);
        return card;
    }

    private LinearLayout buildControlBar(boolean initialResolveLocalV6) {
        LinearLayout row = new LinearLayout(ctx);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(4);
        lp.bottomMargin = dp(8);
        row.setLayoutParams(lp);

        toggleAllBtn = new TextView(ctx);
        toggleAllBtn.setText("全部展开明细");
        toggleAllBtn.setTextColor(0xFF38BDF8);
        toggleAllBtn.setTextSize(12.5f);
        toggleAllBtn.setTypeface(Typeface.DEFAULT_BOLD);
        toggleAllBtn.setBackground(roundBox(0xFF111827, 0xFF1F2937, 8));
        toggleAllBtn.setPadding(dp(10), dp(6), dp(10), dp(6));
        toggleAllBtn.setOnClickListener(v -> {
            allExpanded = !allExpanded;
            toggleAllBtn.setText(allExpanded ? "全部收起明细" : "全部展开明细");
            for (ExpandableCard c : moduleCards) {
                c.setExpanded(allExpanded);
            }
        });
        row.addView(toggleAllBtn);

        View spacer = new View(ctx);
        spacer.setLayoutParams(new LinearLayout.LayoutParams(0, 1, 1f));
        row.addView(spacer);

        TextView swLabel = new TextView(ctx);
        swLabel.setText("解析本机IPv6归属");
        swLabel.setTextColor(0xFF94A3B8);
        swLabel.setTextSize(11.5f);
        swLabel.setPadding(0, 0, dp(6), 0);
        row.addView(swLabel);

        localV6Switch = new Switch(ctx);
        localV6Switch.setChecked(initialResolveLocalV6);
        localV6Switch.setOnCheckedChangeListener((buttonView, isChecked) -> actions.onToggleLocalIpv6(isChecked));
        row.addView(localV6Switch);
        return row;
    }

    private ExpandableCard addModuleCard(LinearLayout parent, String titleText) {
        LinearLayout card = makeCardBox();

        LinearLayout header = new LinearLayout(ctx);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);

        TextView title = new TextView(ctx);
        title.setText(titleText);
        title.setTextColor(0xFFF8FAFC);
        title.setTextSize(14f);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        header.addView(title);

        TextView badge = makeBadge("待检测", 0xFF1E293B, 0xFF94A3B8);
        header.addView(badge);
        card.addView(header);

        TextView summary = new TextView(ctx);
        summary.setText("等待检测...");
        summary.setTextColor(0xFFCBD5E1);
        summary.setTextSize(12.5f);
        summary.setPadding(0, dp(6), 0, dp(4));
        card.addView(summary);

        LinearLayout detailBox = new LinearLayout(ctx);
        detailBox.setOrientation(LinearLayout.VERTICAL);
        detailBox.setPadding(0, dp(4), 0, dp(4));
        detailBox.setVisibility(View.GONE);
        card.addView(detailBox);

        TextView hint = new TextView(ctx);
        hint.setText("▼ 展开全部明细");
        hint.setTextColor(0xFF38BDF8);
        hint.setTextSize(11.5f);
        hint.setPadding(0, dp(4), 0, 0);
        card.addView(hint);

        final ExpandableCard ec = new ExpandableCard(card, badge, summary, detailBox, hint);
        card.setOnClickListener(v -> ec.setExpanded(!ec.expanded));
        moduleCards.add(ec);
        parent.addView(card);
        return ec;
    }

    public void setScanningState(boolean scanning, int done, int total, String msg) {
        if (scanning) {
            scanBtn.setText("停止当前扫描");
            scanBtn.setBackground(roundBox(0xFF334155, 0xFF475569, 12));
            scanBtn.setTextColor(0xFFF8FAFC);
            progressBar.setVisibility(View.VISIBLE);
            int pct = total > 0 ? Math.min(98, Math.round(done * 100f / total)) : 10;
            progressBar.setProgress(Math.max(8, pct));
            statusTv.setVisibility(View.VISIBLE);
            statusTv.setText(msg);
        } else {
            scanBtn.setText("⚡ 开始一键深度体检");
            scanBtn.setBackground(roundBox(0xFF38BDF8, 0xFF38BDF8, 12));
            scanBtn.setTextColor(0xFF0B1120);
            progressBar.setVisibility(View.GONE);
            statusTv.setVisibility(View.GONE);
        }
    }

    public void bindPartial(ScanModels.ScanReport r) {
        bindModulesOnly(r);
        if (!r.egress.primaryIp.isEmpty()) {
            String loc = (r.egress.countryCode + " " + r.egress.city).trim();
            ipSummaryTv.setText("出口 IP: " + r.egress.primaryIp
                    + (loc.isEmpty() ? "" : " · " + loc)
                    + (r.egress.colo.isEmpty() ? "" : " · CF:" + r.egress.colo));
            String asnPtr = r.egress.asn;
            if (!r.egress.hostname.isEmpty()) {
                asnPtr += (asnPtr.isEmpty() ? "" : " · ") + r.egress.hostname;
            }
            asnPtrTv.setText(asnPtr.isEmpty() ? "ASN / PTR: 解析中..." : asnPtr);
        }
    }

    public void bindFinal(ScanModels.ScanReport r) {
        if (r == null) return;
        scoreRing.setCheckSummary(r.riskChecksPassed, r.riskChecksTotal, "风控绿灯");
        gradeTv.setText(r.purityGrade);
        archetypeTv.setText(r.nodeArchetype.isEmpty() ? "实测完成" : r.nodeArchetype);

        String rawPill = r.purity.ippureOk
                ? ("IPPure " + r.purity.ippureFraudScore + "/100")
                : ("风险: " + ReportFormatter.riskLabel(r.sharedRiskLevel));
        int rawPillColor = r.purity.ippureOk
                ? (r.purity.ippureFraudScore >= 50 ? 0xFFEF4444 : (r.purity.ippureFraudScore >= 25 ? 0xFFF59E0B : 0xFF10B981))
                : riskColor(r.sharedRiskLevel);
        styleBadge(riskBadgeTv, rawPill, rawPillColor);

        String pcPill = r.purity.proxyCheckOk
                ? ("ProxyCheck " + r.purity.proxyCheckRisk + "/100")
                : ("完整度 " + r.completenessPercent + "%");
        int pcColor = r.purity.proxyCheckOk
                ? ((r.purity.proxyCheckProxy || r.purity.proxyCheckRisk >= 50) ? 0xFFEF4444 : (r.purity.proxyCheckRisk >= 25 ? 0xFFF59E0B : 0xFF10B981))
                : 0xFF38BDF8;
        styleBadge(completenessTv, pcPill, pcColor);

        ScanModels.EgressResult eg = r.egress;
        String loc = (eg.countryCode + " " + eg.city).trim();
        ipSummaryTv.setText("出口 IP: " + (eg.primaryIp.isEmpty() ? "--" : eg.primaryIp)
                + (loc.isEmpty() ? "" : " · " + loc)
                + (eg.colo.isEmpty() ? "" : " · CF:" + eg.colo));

        String ptr = !r.purity.ptrHostname.isEmpty() ? r.purity.ptrHostname : eg.hostname;
        StringBuilder asnPtr = new StringBuilder();
        if (!eg.asn.isEmpty()) asnPtr.append(eg.asn);
        if (!ptr.isEmpty()) {
            if (asnPtr.length() > 0) asnPtr.append(" · ");
            asnPtr.append(ptr);
        }
        asnPtrTv.setText(asnPtr.length() == 0 ? "ASN / PTR: 无记录" : asnPtr.toString());

        SimpleDateFormat fmt = new SimpleDateFormat("MM-dd HH:mm", Locale.US);
        String timeTag = r.timestampMs > 0 ? (" · " + fmt.format(new Date(r.timestampMs))) : "";
        noteChipTv.setText("节点备注：" + (r.nodeNote.isEmpty() ? "未命名（点此编辑）" : r.nodeNote) + timeTag);

        bindAiRow(r);
        bindDiagnosis(r);
        bindModulesOnly(r);
    }

    private void bindAiRow(ScanModels.ScanReport r) {
        if (r.aiServices == null || r.aiServices.isEmpty()) {
            renderEmptyAiRow();
            return;
        }
        aiRowLayout.removeAllViews();
        for (int i = 0; i < r.aiServices.size(); i++) {
            final ScanModels.AiServiceResult ai = r.aiServices.get(i);
            int color = aiStatusColor(ai);
            String bigStatus = shortAiStatus(ai.statusBadge);
            String line2 = "API " + (ai.apiHttpCode > 0 ? ai.apiHttpCode : "×")
                    + (ai.apiLatencyMs > 0 ? "·" + ai.apiLatencyMs + "ms" : "");
            String sub = ai.isSplitRouted
                    ? ("分流 " + (ai.effectiveCountryCode.isEmpty() ? "可达" : ai.effectiveCountryCode))
                    : (ai.effectiveRiskTotal > 0 ? ("风控 " + ai.effectiveRiskFails + " 红") : (ai.effectiveCountryCode + " " + ai.traceColo).trim());
            LinearLayout tile = makeAiTile(ai.serviceName, bigStatus, line2, sub, color, i > 0);
            tile.setOnClickListener(v -> showAiDetailDialog(ai));
            aiRowLayout.addView(tile);
        }
    }

    private String shortAiStatus(String badge) {
        if (badge == null || badge.isEmpty()) return "--";
        if ("可达·风控全绿".equals(badge)) return "全绿可达";
        if ("可达·有告警".equals(badge)) return "有告警";
        if ("可达·高风险".equals(badge)) return "高风险";
        return badge;
    }

    private int aiStatusColor(ScanModels.AiServiceResult ai) {
        if ("可达·风控全绿".equals(ai.statusBadge)) return 0xFF10B981;
        if ("可达·有告警".equals(ai.statusBadge)) return 0xFFF59E0B;
        return 0xFFEF4444;
    }

    private void showAiDetailDialog(ScanModels.AiServiceResult ai) {
        StringBuilder sb = new StringBuilder();
        sb.append("实测状态: ").append(ai.statusBadge).append('\n');
        sb.append("生效地区: ").append(ai.effectiveCountryCode.isEmpty() ? "未知" : ai.effectiveCountryCode);
        if (!ai.effectiveIp.isEmpty()) {
            sb.append(" | 生效 IP: ").append(ai.effectiveIp);
        }
        sb.append("\n分流状态: ").append(ai.isSplitRouted ? "独立分流链路" : "跟随主出口").append('\n');
        sb.append("Web 端点: HTTP ").append(ai.webHttpCode).append(" (").append(ai.webLatencyMs).append("ms)\n");
        sb.append("API 端点: HTTP ").append(ai.apiHttpCode).append(" (").append(ai.apiLatencyMs).append("ms) · ")
                .append(ai.endpointNote).append("\n\n");
        sb.append("实测事实明细:\n");
        for (String reason : ai.reasons) {
            sb.append("• ").append(reason).append('\n');
        }
        if (ai.splitPurity != null && ai.splitPurity.hasAnyCoreEvidence) {
            sb.append("\n分流出口 IP 第三方风控复核:\n");
            sb.append("• proxy=").append(ai.splitPurity.proxy)
                    .append(", hosting=").append(ai.splitPurity.hosting)
                    .append(", DNSBL=").append(ai.splitPurity.dnsblHits).append('/').append(ai.splitPurity.dnsblChecked).append('\n');
            if (!ai.splitPurity.ptrHostname.isEmpty()) {
                sb.append("• PTR: ").append(ai.splitPurity.ptrHostname).append('\n');
            }
        }
        new AlertDialog.Builder(ctx, android.R.style.Theme_Material_Dialog_Alert)
                .setTitle(ai.serviceName + " 端点实测详情")
                .setMessage(sb.toString())
                .setPositiveButton("关闭", null)
                .show();
    }

    private void bindDiagnosis(ScanModels.ScanReport r) {
        diagListLayout.removeAllViews();
        if (r.diagnosisItems.isEmpty()) {
            addDetailLine(diagListLayout, "暂无研判结论", 0xFF94A3B8);
            return;
        }
        for (ScanModels.DiagnosisItem d : r.diagnosisItems) {
            int c = "HIGH".equals(d.severity) ? 0xFFEF4444
                    : ("MED".equals(d.severity) ? 0xFFF59E0B
                    : ("LOW".equals(d.severity) ? 0xFF38BDF8 : 0xFF10B981));
            TextView tv = new TextView(ctx);
            tv.setText("[" + d.severity + "] " + d.title + "\n" + d.detail);
            tv.setTextColor(0xFFE2E8F0);
            tv.setTextSize(12f);
            tv.setBackground(roundBox(0xFF0F172A, c, 8));
            tv.setPadding(dp(10), dp(8), dp(10), dp(8));
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
            lp.bottomMargin = dp(6);
            tv.setLayoutParams(lp);
            diagListLayout.addView(tv);
        }
    }

    private void bindModulesOnly(ScanModels.ScanReport r) {
        // 1. Purity card
        ScanModels.PurityResult pu = r.purity;
        styleBadge(purityCard.badgeTv, ReportFormatter.riskLabel(r.sharedRiskLevel), riskColor(r.sharedRiskLevel));
        if (pu.targetIp.isEmpty()) {
            purityCard.summaryTv.setText("等待主出口 IP...");
        } else if (pu.skippedIpv6Only) {
            purityCard.summaryTv.setText("纯 IPv6 出口 (" + pu.targetIp + ")，已跳过 IPv4 黑名单检测");
        } else {
            StringBuilder pSum = new StringBuilder();
            if (pu.ippureOk) pSum.append("IPPure 欺诈分 ").append(pu.ippureFraudScore).append("/100");
            if (pu.proxyCheckOk) {
                if (pSum.length() > 0) pSum.append(" · ");
                pSum.append("ProxyCheck 风险 ").append(pu.proxyCheckRisk).append(" (")
                        .append(pu.proxyCheckProxy ? "代理" : pu.proxyCheckType).append(')');
            }
            if (pu.googleCheckOk) {
                if (pSum.length() > 0) pSum.append(" · ");
                pSum.append(pu.googleBlocked ? "Google 拦截" : "Google 放行");
            }
            if (pSum.length() > 0) pSum.append(" · ");
            pSum.append("DNSBL ").append(pu.dnsblHits).append('/').append(pu.dnsblChecked);
            purityCard.summaryTv.setText(pSum.toString());
        }
        purityCard.detailBox.removeAllViews();
        if (pu.ippureOk) {
            int ic = pu.ippureFraudScore >= 50 ? 0xFFEF4444 : (pu.ippureFraudScore >= 20 ? 0xFFF59E0B : 0xFF10B981);
            addDetailLine(purityCard.detailBox, "IPPure 欺诈分: " + pu.ippureFraudScore + "/100 · 住宅="
                    + pu.ippureResidential + " · 广播=" + pu.ippureBroadcast, ic);
        }
        if (pu.proxyCheckOk) {
            int pc = (pu.proxyCheckProxy || pu.proxyCheckRisk >= 50) ? 0xFFEF4444 : (pu.proxyCheckRisk >= 20 ? 0xFFF59E0B : 0xFF10B981);
            addDetailLine(purityCard.detailBox, "ProxyCheck v2: proxy=" + pu.proxyCheckProxy + " · type=" + pu.proxyCheckType
                    + " · risk=" + pu.proxyCheckRisk + "/100 · 活跃设备(IP/段)=" + pu.proxyCheckDevicesIp + "/" + pu.proxyCheckDevicesSubnet, pc);
        }
        if (pu.blackboxOk) {
            addDetailLine(purityCard.detailBox, "IPInfo Blackbox: " + (pu.blackboxFlagged ? "Y（命中代理/滥用库）" : "N（未命中）"),
                    pu.blackboxFlagged ? 0xFFEF4444 : 0xFF10B981);
        }
        if (pu.sfsOk) {
            addDetailLine(purityCard.detailBox, "StopForumSpam: " + (pu.sfsAppears ? "命中 频次=" + pu.sfsFrequency : "0 命中（干净）"),
                    pu.sfsAppears ? 0xFFEF4444 : 0xFF10B981);
        }
        if (pu.googleCheckOk) {
            addDetailLine(purityCard.detailBox, "Google 实测: " + pu.googleStatusNote,
                    pu.googleBlocked ? 0xFFEF4444 : 0xFF10B981);
        }
        if (!pu.ptrHostname.isEmpty()) {
            addDetailLine(purityCard.detailBox, "PTR 反向解析: " + pu.ptrHostname,
                    pu.matchedPtrKeywords.isEmpty() ? 0xFFCBD5E1 : 0xFFF59E0B);
        }
        if (!pu.companyName.isEmpty()) {
            addDetailLine(purityCard.detailBox, "Company: " + pu.companyName + " vs " + pu.asn,
                    pu.companyAsnMismatch ? 0xFFF59E0B : 0xFFCBD5E1);
        }
        if (!pu.rdapName.isEmpty() || !pu.rdapCidr.isEmpty()) {
            addDetailLine(purityCard.detailBox, "RDAP 权威段: " + pu.rdapName + " (" + pu.rdapCountry + ") · " + pu.rdapCidr, 0xFFCBD5E1);
        }
        for (ScanModels.DnsblItem b : pu.dnsblItems) {
            int bc = "LISTED".equals(b.status) ? 0xFFEF4444 : ("CLEAN".equals(b.status) ? 0xFF10B981 : 0xFF94A3B8);
            addDetailLine(purityCard.detailBox, "DNSBL [" + b.label + "]: " + b.status
                    + (b.answer.isEmpty() ? "" : " (" + b.answer + ")"), bc);
        }
        for (String dec : r.scoreDeductions) {
            addDetailLine(purityCard.detailBox, "属性/告警: " + dec, 0xFFF59E0B);
        }
        for (String ev : r.sharedRiskEvidence) {
            addDetailLine(purityCard.detailBox, ev, ev.startsWith("[红]") ? 0xFFEF4444 : 0xFF94A3B8);
        }

        // 2. DNS card
        ScanModels.DnsResult dns = r.dns;
        int dnsColor = "LEAK".equals(dns.leakStatus) ? 0xFFEF4444
                : ("CLEAN".equals(dns.leakStatus) ? 0xFF10B981
                : ("PUBLIC_DNS".equals(dns.leakStatus) ? 0xFF38BDF8 : 0xFF94A3B8));
        styleBadge(dnsCard.badgeTv, "LEAK".equals(dns.leakStatus) ? "存在泄漏" : ("CLEAN".equals(dns.leakStatus) ? "无泄漏" : "已检测"), dnsColor);
        dnsCard.summaryTv.setText(dns.leakLabel + (dns.fakeIpDetected ? " · Fake-IP 已开启" : ""));
        dnsCard.detailBox.removeAllViews();
        addDetailLine(dnsCard.detailBox, "权威 DNS 出口 IP: " + (dns.dnsIp.isEmpty() ? "--" : dns.dnsIp), 0xFFCBD5E1);
        addDetailLine(dnsCard.detailBox, "DNS 归属地: " + (dns.dnsGeo.isEmpty() ? "--" : dns.dnsGeo), dnsColor);
        if (!dns.ednsIp.isEmpty()) {
            addDetailLine(dnsCard.detailBox, "EDNS Client: " + dns.ednsIp + " (" + dns.ednsGeo + ")", 0xFF94A3B8);
        }
        addDetailLine(dnsCard.detailBox, "本机 Fake-IP 探测: " + (dns.fakeIpDetected ? dns.fakeIpSample : "未命中常见 Fake-IP 段"), 0xFFCBD5E1);
        if (!dns.error.isEmpty()) {
            addDetailLine(dnsCard.detailBox, "错误: " + dns.error, 0xFFF59E0B);
        }

        // 3. Egress card
        ScanModels.EgressResult eg = r.egress;
        int egColor = "UNIFIED".equals(eg.consistencyStatus) || "SPLIT_CN".equals(eg.consistencyStatus)
                ? 0xFF10B981 : ("DRIFT".equals(eg.consistencyStatus) ? 0xFFF59E0B : 0xFFEF4444);
        styleBadge(egressCard.badgeTv, eg.consistencyLabel, egColor);
        int okSources = 0;
        for (ScanModels.EgressSourceResult s : eg.sources) if (s.success) okSources++;
        egressCard.summaryTv.setText(okSources + "/" + eg.sources.size() + " 源成功 · "
                + (eg.publicIpv6.isEmpty() ? "无公网 IPv6 出口" : "IPv6: " + eg.publicIpv6));
        egressCard.detailBox.removeAllViews();
        for (ScanModels.EgressSourceResult s : eg.sources) {
            if (s.success) {
                addDetailLine(egressCard.detailBox, "[" + s.regionGroup + "] " + s.sourceName + " → "
                        + s.ip + " (" + s.countryCode + " " + s.city + ", " + s.latencyMs + "ms)", 0xFFCBD5E1);
            } else {
                addDetailLine(egressCard.detailBox, "[" + s.regionGroup + "] " + s.sourceName + " → 失败: " + s.error, 0xFF94A3B8);
            }
        }

        // 4. Latency card
        ScanModels.LatencyResult lat = r.latency;
        int latColor = lat.failCount > 0 || lat.avgMs > 1500 ? 0xFFEF4444
                : (lat.avgMs > 800 ? 0xFFF59E0B : 0xFF10B981);
        styleBadge(latencyCard.badgeTv, lat.ratingLabel, latColor);
        latencyCard.summaryTv.setText("平均 " + lat.avgMs + "ms · 抖动 ±" + lat.jitterMs + "ms · 失败 "
                + lat.failCount + "/" + lat.totalCount + (lat.colo.isEmpty() ? "" : " · CF:" + lat.colo));
        latencyCard.detailBox.removeAllViews();
        for (ScanModels.LatencySample sm : lat.samples) {
            addDetailLine(latencyCard.detailBox,
                    "第 " + sm.index + " 次 HTTPS TTFB: " + (sm.success ? sm.ttfbMs + "ms (" + sm.colo + ")" : "失败 (" + sm.error + ")"),
                    sm.success ? 0xFFCBD5E1 : 0xFFEF4444);
        }

        // 5. Device Env card
        ScanModels.DeviceEnvResult env = r.deviceEnv;
        int envColor = env.envMismatch ? 0xFFF59E0B : 0xFF10B981;
        styleBadge(deviceCard.badgeTv, env.envMismatch ? "存在差异" : "基本一致", envColor);
        deviceCard.summaryTv.setText((env.vpnActive ? "VPN 活跃 " + env.vpnInterfaces : "未检测到 VPN")
                + " · 时区 " + env.timezoneId + " · SIM=" + (env.simCountryIso.isEmpty() ? "--" : env.simCountryIso));
        deviceCard.detailBox.removeAllViews();
        addDetailLine(deviceCard.detailBox, "系统语言: " + env.localeTag + " | 运营商: "
                + (env.networkOperator.isEmpty() ? "--" : env.networkOperator) + " (" + env.networkCountryIso + ")", 0xFFCBD5E1);
        addDetailLine(deviceCard.detailBox, "物理网卡: " + env.physicalInterfaces, 0xFF94A3B8);
        for (ScanModels.LocalIpv6Info v6 : env.localIpv6List) {
            addDetailLine(deviceCard.detailBox, "物理 IPv6 [" + v6.ifaceName + "]: " + v6.address
                    + (v6.resolvedLocation.isEmpty() ? "" : " → " + v6.resolvedLocation), 0xFFF59E0B);
        }
        for (String note : env.mismatchNotes) {
            addDetailLine(deviceCard.detailBox, "差异提示: " + note, 0xFFF59E0B);
        }

        // 6. AI Detail card
        styleBadge(aiDetailCard.badgeTv, r.aiServices.size() + " 项端点", 0xFF38BDF8);
        StringBuilder aiSum = new StringBuilder();
        aiDetailCard.detailBox.removeAllViews();
        for (ScanModels.AiServiceResult ai : r.aiServices) {
            if (aiSum.length() > 0) aiSum.append(" · ");
            aiSum.append(ai.serviceName).append(':').append(shortAiStatus(ai.statusBadge));
            addDetailLine(aiDetailCard.detailBox, ai.serviceName + " [" + ai.statusBadge + "] "
                    + (ai.isSplitRouted ? "分流出口=" + ai.effectiveIp + "(" + ai.effectiveCountryCode + ") · " : "")
                    + "Web=" + ai.webHttpCode + "(" + ai.webLatencyMs + "ms) · API=" + ai.apiHttpCode + "(" + ai.apiLatencyMs + "ms)",
                    aiStatusColor(ai));
        }
        aiDetailCard.summaryTv.setText(aiSum.length() == 0 ? "等待评测..." : aiSum.toString());
    }

    private LinearLayout makeCardBox() {
        LinearLayout card = new LinearLayout(ctx);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setBackground(roundBox(0xFF111827, 0xFF1F2937, 14));
        int p = dp(14);
        card.setPadding(p, p, p, p);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(10);
        card.setLayoutParams(lp);
        return card;
    }

    private TextView makeBadge(String text, int bg, int fg) {
        TextView tv = new TextView(ctx);
        tv.setText(text);
        tv.setTextColor(fg);
        tv.setTextSize(11f);
        tv.setTypeface(Typeface.DEFAULT_BOLD);
        tv.setBackground(roundBox(bg, bg, 10));
        tv.setPadding(dp(8), dp(3), dp(8), dp(3));
        return tv;
    }

    private void styleBadge(TextView tv, String text, int accentColor) {
        tv.setText(text);
        tv.setTextColor(accentColor);
        int bg = (accentColor & 0x00FFFFFF) | 0x22000000;
        tv.setBackground(roundBox(bg, accentColor, 10));
    }

    private void addDetailLine(LinearLayout box, String text, int color) {
        TextView tv = new TextView(ctx);
        tv.setText("• " + text);
        tv.setTextColor(color);
        tv.setTextSize(11.5f);
        tv.setPadding(0, dp(2), 0, dp(2));
        box.addView(tv);
    }

    private GradientDrawable roundBox(int fill, int stroke, int radiusDp) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(fill);
        d.setCornerRadius(dp(radiusDp));
        d.setStroke(Math.max(1, dp(1)), stroke);
        return d;
    }

    private int riskColor(String level) {
        if ("LOW".equals(level)) return 0xFF10B981;
        if ("MED".equals(level)) return 0xFFF59E0B;
        if ("HIGH".equals(level)) return 0xFFEF4444;
        return 0xFF94A3B8;
    }

    private int scoreColor(int score) {
        if (score >= 85) return 0xFF10B981;
        if (score >= 65) return 0xFF38BDF8;
        if (score >= 45) return 0xFFF59E0B;
        return 0xFFEF4444;
    }

    private int dp(int val) {
        return Math.round(val * dp);
    }
}
