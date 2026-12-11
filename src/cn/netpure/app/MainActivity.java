package cn.netpure.app;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.view.View;
import android.view.WindowInsets;
import android.widget.EditText;
import android.widget.Toast;

import cn.netpure.app.model.ScanModels;
import cn.netpure.app.probe.ScanCoordinator;
import cn.netpure.app.storage.HistoryStore;
import cn.netpure.app.storage.ReportFormatter;
import cn.netpure.app.ui.DashboardBinder;
import cn.netpure.app.ui.HistoryDialog;

import java.util.List;

/**
 * Main single-screen dashboard activity for NetPure.
 */
public class MainActivity extends Activity implements DashboardBinder.Actions {

    private HistoryStore historyStore;
    private ScanCoordinator coordinator;
    private DashboardBinder ui;

    private ScanModels.ScanReport currentReport;
    private boolean scanning = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        historyStore = new HistoryStore(this);
        coordinator = new ScanCoordinator();
        ui = new DashboardBinder(this, historyStore.isResolveLocalIpv6Enabled(), this);
        setContentView(ui.rootContainer);

        applySystemBarInsets();

        List<ScanModels.ScanReport> saved = historyStore.loadAll();
        if (!saved.isEmpty()) {
            currentReport = saved.get(0);
            ui.bindFinal(currentReport);
        }
    }

    private void applySystemBarInsets() {
        final float dp = getResources().getDisplayMetrics().density;
        ui.rootContainer.setOnApplyWindowInsetsListener((v, insets) -> {
            int top = insets.getSystemWindowInsetTop();
            int bottom = insets.getSystemWindowInsetBottom();
            ui.headerBar.setPadding(
                    Math.round(14 * dp),
                    top + Math.round(10 * dp),
                    Math.round(14 * dp),
                    Math.round(10 * dp)
            );
            ui.scrollView.setPadding(0, 0, 0, bottom);
            return insets;
        });
    }

    @Override
    public void onStartOrCancelScan() {
        if (scanning) {
            coordinator.cancel();
            scanning = false;
            ui.setScanningState(false, 0, 6, "");
            Toast.makeText(this, "已停止当前扫描", Toast.LENGTH_SHORT).show();
            return;
        }

        scanning = true;
        ui.setScanningState(true, 0, 6, "正在启动六维并发体检...");
        coordinator.startScan(this, historyStore.isResolveLocalIpv6Enabled(), new ScanCoordinator.Listener() {
            @Override
            public void onProgress(final int completedModules, final int totalModules,
                                   final String statusText, final ScanModels.ScanReport partial) {
                runOnUiThread(() -> {
                    if (!scanning) return;
                    ui.setScanningState(true, completedModules, totalModules, statusText);
                    ui.bindPartial(partial);
                });
            }

            @Override
            public void onFinished(final ScanModels.ScanReport finalReport) {
                runOnUiThread(() -> {
                    scanning = false;
                    currentReport = finalReport;
                    historyStore.saveOrUpdate(finalReport);
                    ui.setScanningState(false, 6, 6, "");
                    ui.bindFinal(finalReport);
                });
            }
        });
    }

    @Override
    public void onEditNote() {
        if (currentReport == null) {
            Toast.makeText(this, "请先完成一次扫描或从历史记录选择节点", Toast.LENGTH_SHORT).show();
            return;
        }
        editNoteForReport(currentReport);
    }

    private void editNoteForReport(final ScanModels.ScanReport target) {
        final EditText input = new EditText(this);
        input.setHint("例如：机场A-日本大阪2");
        input.setText(target.nodeNote);
        input.setSelection(input.getText().length());

        new AlertDialog.Builder(this, android.R.style.Theme_Material_Dialog_Alert)
                .setTitle("编辑节点备注")
                .setView(input)
                .setPositiveButton("保存", (d, w) -> {
                    String note = input.getText().toString().trim();
                    target.nodeNote = note;
                    historyStore.updateNote(target.id, note);
                    if (currentReport != null && currentReport.id.equals(target.id)) {
                        currentReport.nodeNote = note;
                        ui.bindFinal(currentReport);
                    }
                    Toast.makeText(this, "备注已更新", Toast.LENGTH_SHORT).show();
                })
                .setNegativeButton("取消", null)
                .show();
    }

    @Override
    public void onOpenHistory() {
        HistoryDialog.show(this, historyStore, new HistoryDialog.Callback() {
            @Override
            public void onSelectReport(ScanModels.ScanReport report) {
                currentReport = report;
                ui.bindFinal(report);
            }

            @Override
            public void onEditNote(ScanModels.ScanReport report) {
                editNoteForReport(report);
            }
        });
    }

    @Override
    public void onShare() {
        if (currentReport == null) {
            Toast.makeText(this, "暂无可导出的报告，请先执行一次体检", Toast.LENGTH_SHORT).show();
            return;
        }
        String[] options = {
                "复制脱敏深度报告（推荐）",
                "复制完整原始深度报告",
                "系统分享（脱敏版）",
                "系统分享（完整版）"
        };
        new AlertDialog.Builder(this, android.R.style.Theme_Material_Dialog_Alert)
                .setTitle("导出深度体检报告")
                .setItems(options, (d, which) -> {
                    boolean masked = (which == 0 || which == 2);
                    String text = ReportFormatter.formatReport(currentReport, masked);
                    if (which == 0 || which == 1) {
                        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                        if (cm != null) {
                            cm.setPrimaryClip(ClipData.newPlainText("NetPure Report", text));
                            Toast.makeText(this, masked ? "已复制脱敏深度报告" : "已复制完整深度报告", Toast.LENGTH_SHORT).show();
                        }
                    } else {
                        Intent send = new Intent(Intent.ACTION_SEND);
                        send.setType("text/plain");
                        send.putExtra(Intent.EXTRA_TEXT, text);
                        startActivity(Intent.createChooser(send, "分享 NetPure 深度报告"));
                    }
                })
                .show();
    }

    @Override
    public void onToggleLocalIpv6(boolean enabled) {
        historyStore.setResolveLocalIpv6Enabled(enabled);
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        if (coordinator != null) {
            coordinator.shutdown();
        }
    }
}
