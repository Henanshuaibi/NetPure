package cn.netpure.app.ui;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.view.View;

/**
 * Custom Canvas circular gauge displaying real third-party risk checks passed (e.g. "6/6").
 * Zero author-invented 0-100 score.
 */
public final class ScoreRingView extends View {

    private final Paint trackPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint arcPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint centerPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint subPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final RectF oval = new RectF();

    private int passedCount = 0;
    private int totalCount = 0;
    private String subtitle = "风控绿灯";

    public ScoreRingView(Context context) {
        super(context);
        float dp = context.getResources().getDisplayMetrics().density;

        trackPaint.setStyle(Paint.Style.STROKE);
        trackPaint.setStrokeWidth(10f * dp);
        trackPaint.setStrokeCap(Paint.Cap.ROUND);
        trackPaint.setColor(0xFF1E293B);

        arcPaint.setStyle(Paint.Style.STROKE);
        arcPaint.setStrokeWidth(10f * dp);
        arcPaint.setStrokeCap(Paint.Cap.ROUND);
        arcPaint.setColor(0xFF64748B);

        centerPaint.setTextAlign(Paint.Align.CENTER);
        centerPaint.setTypeface(Typeface.create(Typeface.DEFAULT, Typeface.BOLD));
        centerPaint.setTextSize(28f * dp);
        centerPaint.setColor(0xFFF8FAFC);

        subPaint.setTextAlign(Paint.Align.CENTER);
        subPaint.setTextSize(11f * dp);
        subPaint.setColor(0xFF94A3B8);
    }

    public void setCheckSummary(int passed, int total, String subtitle) {
        this.passedCount = Math.max(0, passed);
        this.totalCount = Math.max(0, total);
        this.subtitle = subtitle == null ? "风控绿灯" : subtitle;
        invalidate();
    }

    @Override
    protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        float w = getWidth();
        float h = getHeight();
        float dp = getResources().getDisplayMetrics().density;
        float pad = 12f * dp;
        float size = Math.min(w, h) - pad * 2f;
        float left = (w - size) / 2f;
        float top = (h - size) / 2f;
        oval.set(left, top, left + size, top + size);

        canvas.drawArc(oval, 135f, 270f, false, trackPaint);

        int color = 0xFF64748B;
        float sweep = 0f;
        String label = "--";
        if (totalCount > 0) {
            float ratio = Math.max(0f, Math.min(1f, passedCount / (float) totalCount));
            label = passedCount + "/" + totalCount;
            sweep = 270f * ratio;
            int failed = totalCount - passedCount;
            if (failed == 0) {
                color = 0xFF10B981;
            } else if (failed == 1) {
                color = 0xFFF59E0B;
            } else {
                color = 0xFFEF4444;
            }
        }
        arcPaint.setColor(color);
        if (sweep > 0f) {
            canvas.drawArc(oval, 135f, sweep, false, arcPaint);
        }

        float cx = w / 2f;
        float cy = h / 2f;
        canvas.drawText(label, cx, cy + 8f * dp, centerPaint);
        canvas.drawText(subtitle, cx, cy + 28f * dp, subPaint);
    }
}
