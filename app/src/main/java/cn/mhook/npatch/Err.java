package cn.mhook.npatch;

import android.util.Log;

/* loaded from: /tmp/out219/classes.dex */
public final class Err {
    private Err() {
    }

    public static String brief(Throwable th) {
        log(th);
        return "发生错误，任务已中止：" + detail(th);
    }

    public static String brief(String str, Throwable th) {
        log(th);
        return str + "失败，任务已中止：" + detail(th);
    }

    /** 异常链摘要：类名 + message（最多 3 层），供 UI 直接显示，避免只剩一句「发生错误」。 */
    public static String detail(Throwable th) {
        if (th == null) return "unknown";
        StringBuilder sb = new StringBuilder();
        Throwable c = th;
        int depth = 0;
        while (c != null && depth < 3) {
            if (sb.length() > 0) sb.append(" <- ");
            sb.append(c.getClass().getSimpleName());
            if (c.getMessage() != null) sb.append(": ").append(c.getMessage());
            c = c.getCause();
            depth++;
        }
        return sb.toString();
    }

    public static void log(Throwable th) {
        if (th == null) {
            return;
        }
        try {
            Log.e("mhook.internal", String.valueOf(th), th);
        } catch (Throwable unused) {
        }
    }
}
