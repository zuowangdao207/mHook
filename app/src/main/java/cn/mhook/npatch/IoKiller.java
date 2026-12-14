package cn.mhook.npatch;

import android.content.Context;
import android.content.SharedPreferences;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;

import java.io.File;
import java.util.ArrayList;
import java.util.List;

/**
 * IO 层签名校验重定向（对应 SRPatch-X 的 IO Hook 面，思路参考 ZenPatch 的原生 IO 重定向）。
 * <p>
 * 目标应用常见的自校验写法：读自己安装目录下的 base.apk、或 assets 内的原始包副本，
 * 拿到签名后与硬编码值比对。IO 层做法是把这些读取路径重定向到「原签名包副本」，
 * 使读取结果等于正版签名，从而无需改 dex 即可通过。
 * <p>
 * 配置以 JSON 存在 SharedPreferences，Xposed 侧与重打包侧都从同一份配置取映射表。
 */
public class IoKiller {

    public static final String SP_NAME = "mhook_io_redirect";
    public static final String KEY_PLAN = "plan";

    public static class Entry {
        public String source;
        public String target;

        public Entry() {
        }

        public Entry(String source, String target) {
            this.source = source;
            this.target = target;
        }

        @Override
        public String toString() {
            return source + " -> " + target;
        }
    }

    /** 按目标包信息生成默认映射：安装路径 / 数据目录 apk / assets 内副本 → 原包副本。 */
    public static List<Entry> buildPlan(String pkgName, String installApkPath, String backupPath) {
        List<Entry> plan = new ArrayList<Entry>();
        if (installApkPath != null && installApkPath.length() > 0) {
            plan.add(new Entry(installApkPath, backupPath));
            plan.add(new Entry("/data/app/" + pkgName + "/base.apk", backupPath));
            plan.add(new Entry("/data/app/~~*/" + pkgName + "*/base.apk", backupPath));
        }
        if (pkgName != null && pkgName.length() > 0) {
            plan.add(new Entry("/data/data/" + pkgName + "/files/base.apk", backupPath));
            plan.add(new Entry("/data/data/" + pkgName + "/cache/base.apk", backupPath));
        }
        return plan;
    }

    public static void save(Context ctx, List<Entry> plan) {
        JSONArray arr = new JSONArray();
        if (plan != null) {
            for (Entry e : plan) {
                if (e == null || e.source == null || e.target == null) continue;
                JSONObject o = new JSONObject();
                o.put("source", e.source);
                o.put("target", e.target);
                arr.add(o);
            }
        }
        sp(ctx).edit().putString(KEY_PLAN, arr.toJSONString()).apply();
    }

    public static List<Entry> load(Context ctx) {
        List<Entry> out = new ArrayList<Entry>();
        String raw = sp(ctx).getString(KEY_PLAN, "");
        if (raw == null || raw.length() == 0) return out;
        try {
            JSONArray arr = JSON.parseArray(raw);
            for (int i = 0; i < arr.size(); i++) {
                JSONObject o = arr.getJSONObject(i);
                Entry e = new Entry(o.getString("source"), o.getString("target"));
                if (e.source != null && e.target != null) out.add(e);
            }
        } catch (Throwable ignored) {
        }
        return out;
    }

    /** 导出为可供 hook 侧读取的配置文件（每行 source|target）。 */
    public static File export(Context ctx, List<Entry> plan, File dir) throws java.io.IOException {
        if (dir == null) dir = new File(ctx.getCacheDir(), "iokill");
        if (!dir.exists()) dir.mkdirs();
        File f = new File(dir, "io_redirect.cfg");
        StringBuilder sb = new StringBuilder();
        for (Entry e : plan) sb.append(e.source).append('|').append(e.target).append('\n');
        java.io.FileOutputStream fos = new java.io.FileOutputStream(f);
        try {
            fos.write(sb.toString().getBytes("UTF-8"));
        } finally {
            fos.close();
        }
        return f;
    }

    private static SharedPreferences sp(Context ctx) {
        return ctx.getSharedPreferences(SP_NAME, Context.MODE_PRIVATE);
    }
}
