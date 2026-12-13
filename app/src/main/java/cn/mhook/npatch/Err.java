package cn.mhook.npatch;

import android.util.Log;

/* loaded from: /tmp/out219/classes.dex */
public final class Err {
    private Err() {
    }

    public static String brief(Throwable th) {
        log(th);
        return "发生错误，任务已中止";
    }

    public static String brief(String str, Throwable th) {
        log(th);
        return str + "失败，任务已中止";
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
