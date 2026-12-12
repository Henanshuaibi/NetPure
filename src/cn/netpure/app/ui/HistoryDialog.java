package cn.netpure.app.ui;

import android.app.AlertDialog;
import android.content.Context;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import cn.netpure.app.model.ScanModels;
import cn.netpure.app.storage.HistoryStore;
import cn.netpure.app.storage.ReportFormatter;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Displays up to 20 saved scan records, supports tapping to load, editing node note,
 * deleting individual items, and checking 2 items for side-by-side comparison.
 */
public final class HistoryDialog {

    public interface Callback {
        void onSelectReport(ScanModels.ScanReport report);
        void onEditNote(ScanModels.ScanReport report);
    }

    private HistoryDialog() {}

    public static void show(final Context ctx, final HistoryStore store, final Callback callback) {
        final List<ScanModels.ScanReport> records = store.loadAll();
        if (records.isEmpty()) {
            new AlertDialog.Builder(ctx, android.R.style.Theme_Material_Dialog_Alert)
                    .setTitle("历史记录")
                    .setMessage("暂无历史体检记录，先点击“开始一键深度体检”吧。")
                    .setPositiveButton("确定", null)
                    .show();
            return;
        }

        final float dp = ctx.getResources().getDisplayMetrics().density;
        final Set<String> selectedIds = new LinkedHashSet<>();

        LinearLayout container = new LinearLayout(ctx);
        container.setOrientation(LinearLayout.VERTICAL);
        container.setBackgroundColor(0xFF0B1120);
        int pad = (int) (12 * dp);
        container.setPadding(pad, pad, pad, pad);

        // Top action bar inside history modal
        LinearLayout topActions = new LinearLayout(ctx);
        topActions.setOrientation(LinearLayout.HORIZONTAL);
        topActions.setGravity(Gravity.CENTER_VERTICAL);

        final TextView hintTv = new TextView(ctx);
        hintTv.setText("点击任意记录回看完整报告；勾选 2 条可并排对比");
        hintTv.setTextSize(12f);
        hintTv.setTextColor(0xFF94A3B8);
        LinearLayout.LayoutParams hintLp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        hintTv.setLayoutParams(hintLp);

        final Button compareBtn = new Button(ctx);
        compareBtn.setText("对比 (0/2)");
        compareBtn.setTextSize(12f);
        compareBtn.setAllCaps(false);
        compareBtn.setEnabled(false);

        topActions.addView(hintTv);
        topActions.addView(compareBtn);
        container.addView(topActions);

        ScrollView scroll = new ScrollView(ctx);
        LinearLayout.LayoutParams scrollLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, (int) (400 * dp));
        scroll.setLayoutParams(scrollLp);

        final LinearLayout listLayout = new LinearLayout(ctx);
        listLayout.setOrientation(LinearLayout.VERTICAL);
        scroll.addView(listLayout);
        container.addView(scroll);

        final AlertDialog dialog = new AlertDialog.Builder(ctx, android.R.style.Theme_Material_Dialog_Alert)
                .setTitle("历史记录（" + records.size() + "/20）")
                .setView(container)
                .setNeutralButton("清空全部", (d, w) -> {
                    store.clear();
                    Toast.makeText(ctx, "已清空历史记录", Toast.LENGTH_SHORT).show();
                })
                .setNegativeButton("关闭", null)
                .create();

        final SimpleDateFormat fmt = new SimpleDateFormat("MM-dd HH:mm", Locale.US);

        for (final ScanModels.ScanReport r : records) {
            LinearLayout card = new LinearLayout(ctx);
            card.setOrientation(LinearLayout.HORIZONTAL);
            card.setGravity(Gravity.CENTER_VERTICAL);
            GradientDrawable bg = new GradientDrawable();
            bg.setColor(0xFF111827);
            bg.setCornerRadius(10 * dp);
            bg.setStroke((int) Math.max(1, dp), 0xFF1F2937);
            card.setBackground(bg);
            int cp = (int) (10 * dp);
            card.setPadding(cp, cp, cp, cp);
            LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
            clp.topMargin = (int) (8 * dp);
            card.setLayoutParams(clp);

            CheckBox cb = new CheckBox(ctx);
            cb.setOnCheckedChangeListener((buttonView, isChecked) -> {
                if (isChecked) {
                    if (selectedIds.size() >= 2) {
                        buttonView.setChecked(false);
                        Toast.makeText(ctx, "最多勾选 2 条进行对比", Toast.LENGTH_SHORT).show();
                        return;
                    }
                    selectedIds.add(r.id);
                } else {
                    selectedIds.remove(r.id);
                }
                compareBtn.setText("对比 (" + selectedIds.size() + "/2)");
                compareBtn.setEnabled(selectedIds.size() == 2);
            });
            card.addView(cb);

            LinearLayout infoCol = new LinearLayout(ctx);
            infoCol.setOrientation(LinearLayout.VERTICAL);
            LinearLayout.LayoutParams ilp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            ilp.leftMargin = (int) (6 * dp);
            infoCol.setLayoutParams(ilp);

            String title = (r.nodeNote.isEmpty() ? "" : "[" + r.nodeNote + "] ")
                    + (r.egress.primaryIp.isEmpty() ? "无IP" : r.egress.primaryIp)
                    + (r.egress.countryCode.isEmpty() ? "" : " · " + r.egress.countryCode);
            TextView tvTitle = new TextView(ctx);
            tvTitle.setText(title);
            tvTitle.setTextColor(0xFFF8FAFC);
            tvTitle.setTextSize(13.5f);
            tvTitle.setTypeface(Typeface.DEFAULT_BOLD);

            String aiLine = formatAiLine(r);
            String riskPass = r.riskChecksTotal > 0 ? (r.riskChecksPassed + "/" + r.riskChecksTotal + "绿") : "--";
            String rawPair = (r.purity.ippureOk ? " IPPure:" + r.purity.ippureFraudScore : "")
                    + (r.purity.proxyCheckOk ? " PC:" + r.purity.proxyCheckRisk : "");
            String meta = fmt.format(new Date(r.timestampMs))
                    + " · 风控 " + riskPass + rawPair
                    + " · " + r.latency.avgMs + "ms"
                    + "\n" + aiLine;
            TextView tvMeta = new TextView(ctx);
            tvMeta.setText(meta);
            tvMeta.setTextColor(0xFF94A3B8);
            tvMeta.setTextSize(11.5f);

            infoCol.addView(tvTitle);
            infoCol.addView(tvMeta);
            infoCol.setOnClickListener(v -> {
                dialog.dismiss();
                if (callback != null) {
                    callback.onSelectReport(r);
                }
            });
            card.addView(infoCol);

            TextView btnNote = new TextView(ctx);
            btnNote.setText("备注");
            btnNote.setTextColor(0xFF38BDF8);
            btnNote.setTextSize(12f);
            btnNote.setPadding((int) (8 * dp), (int) (6 * dp), (int) (8 * dp), (int) (6 * dp));
            btnNote.setOnClickListener(v -> {
                dialog.dismiss();
                if (callback != null) {
                    callback.onEditNote(r);
                }
            });
            card.addView(btnNote);

            TextView btnDel = new TextView(ctx);
            btnDel.setText("删");
            btnDel.setTextColor(0xFFEF4444);
            btnDel.setTextSize(12f);
            btnDel.setPadding((int) (6 * dp), (int) (6 * dp), (int) (4 * dp), (int) (6 * dp));
            btnDel.setOnClickListener(v -> {
                store.delete(r.id);
                selectedIds.remove(r.id);
                listLayout.removeView(card);
                compareBtn.setText("对比 (" + selectedIds.size() + "/2)");
                compareBtn.setEnabled(selectedIds.size() == 2);
            });
            card.addView(btnDel);

            listLayout.addView(card);
        }

        compareBtn.setOnClickListener(v -> {
            List<ScanModels.ScanReport> pair = new ArrayList<>();
            for (ScanModels.ScanReport r : records) {
                if (selectedIds.contains(r.id)) {
                    pair.add(r);
                }
            }
            if (pair.size() == 2) {
                CompareDialog.show(ctx, pair.get(0), pair.get(1));
            }
        });

        dialog.show();
    }

    private static String formatAiLine(ScanModels.ScanReport r) {
        StringBuilder sb = new StringBuilder();
        for (ScanModels.AiServiceResult ai : r.aiServices) {
            if (sb.length() > 0) sb.append(" | ");
            sb.append(ai.serviceName).append(':').append(ai.statusBadge.isEmpty() ? ai.ratingLabel : ai.statusBadge);
        }
        return sb.length() == 0 ? "AI 未检测" : sb.toString();
    }
}
