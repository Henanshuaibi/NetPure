package cn.netpure.app.storage;

import android.content.Context;
import android.content.SharedPreferences;

import cn.netpure.app.model.ScanModels;

import java.util.ArrayList;
import java.util.List;

/**
 * SharedPreferences-backed persistence for the latest 20 deep scan reports and user preferences.
 */
public final class HistoryStore {

    private static final String PREF_NAME = "netpure_prefs";
    private static final String KEY_HISTORY = "history_json_v1";
    private static final String KEY_RESOLVE_LOCAL_V6 = "resolve_local_v6";

    private final SharedPreferences prefs;

    public HistoryStore(Context ctx) {
        this.prefs = ctx.getApplicationContext().getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
    }

    public boolean isResolveLocalIpv6Enabled() {
        return prefs.getBoolean(KEY_RESOLVE_LOCAL_V6, true);
    }

    public void setResolveLocalIpv6Enabled(boolean enabled) {
        prefs.edit().putBoolean(KEY_RESOLVE_LOCAL_V6, enabled).apply();
    }

    public List<ScanModels.ScanReport> loadAll() {
        String raw = prefs.getString(KEY_HISTORY, "");
        return HistoryCodec.fromJson(raw);
    }

    public void saveOrUpdate(ScanModels.ScanReport report) {
        if (report == null || report.id.isEmpty()) {
            return;
        }
        List<ScanModels.ScanReport> list = loadAll();
        List<ScanModels.ScanReport> updated = new ArrayList<>();
        updated.add(report);
        for (ScanModels.ScanReport item : list) {
            if (!report.id.equals(item.id)) {
                updated.add(item);
            }
            if (updated.size() >= HistoryCodec.MAX_HISTORY) {
                break;
            }
        }
        prefs.edit().putString(KEY_HISTORY, HistoryCodec.toJson(updated)).apply();
    }

    public void updateNote(String reportId, String note) {
        if (reportId == null || reportId.isEmpty()) {
            return;
        }
        List<ScanModels.ScanReport> list = loadAll();
        for (ScanModels.ScanReport item : list) {
            if (reportId.equals(item.id)) {
                item.nodeNote = note == null ? "" : note.trim();
                break;
            }
        }
        prefs.edit().putString(KEY_HISTORY, HistoryCodec.toJson(list)).apply();
    }

    public void delete(String reportId) {
        if (reportId == null || reportId.isEmpty()) {
            return;
        }
        List<ScanModels.ScanReport> list = loadAll();
        List<ScanModels.ScanReport> kept = new ArrayList<>();
        for (ScanModels.ScanReport item : list) {
            if (!reportId.equals(item.id)) {
                kept.add(item);
            }
        }
        prefs.edit().putString(KEY_HISTORY, HistoryCodec.toJson(kept)).apply();
    }

    public void clear() {
        prefs.edit().remove(KEY_HISTORY).apply();
    }
}
