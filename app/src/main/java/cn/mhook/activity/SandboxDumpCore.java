package cn.mhook.activity;

import android.content.Context;
import android.os.Build;
import android.os.Process;

import java.io.File;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import top.niunaijun.blackbox.BlackBoxCore;
import top.niunaijun.blackbox.entity.AppConfig;
import top.niunaijun.blackbox.entity.pm.InstallResult;

/**
 * 沙箱分析内核：装包前的 ABI/位数准入、安装、静默拉起、环境诊断。
 * <p>
 * 设计原则：失败必须给出「具体阶段 + 具体原因」，不允许把安装失败、进程启动失败、
 * 位数不匹配统一显示成「失败」。BlackBox（fdavids77/BlackBoxReborn，VirtualApp 血统）
 * 的 guest 位数由目标 APK 的 lib/ 决定，而本包只编了 arm64-v8a 的 libblackbox.so，
 * 因此 32 位目标在 64 位宿主上必然没有 loader —— 这一条必须在装包前拦住并说明。
 */
public class SandboxDumpCore {

    public static class AbiInfo {
        public final Set<String> abis = new LinkedHashSet<String>();
        public boolean has32;
        public boolean has64;

        @Override
        public String toString() {
            StringBuilder sb = new StringBuilder();
            for (String a : abis) {
                if (sb.length() > 0) sb.append('/');
                sb.append(a);
            }
            return sb.length() == 0 ? "无 native 库（纯 Java）" : sb.toString();
        }
    }

    public static class Outcome {
        public final String stage;
        public final boolean ok;
        public final String pkg;
        public final String msg;

        Outcome(String stage, boolean ok, String pkg, String msg) {
            this.stage = stage;
            this.ok = ok;
            this.pkg = pkg;
            this.msg = msg;
        }

        public static Outcome fail(String stage, String msg) {
            return new Outcome(stage, false, null, msg);
        }
    }

    /** 目标 APK 的 native ABI 分布。 */
    public static AbiInfo inspectApkAbi(File apk) {
        AbiInfo info = new AbiInfo();
        try (ZipFile zf = new ZipFile(apk)) {
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                String n = en.nextElement().getName();
                if (!n.startsWith("lib/") || !n.endsWith(".so")) continue;
                String[] seg = n.split("/");
                if (seg.length < 3) continue;
                String abi = seg[1];
                info.abis.add(abi);
                if (is32(abi)) info.has32 = true;
                if (is64(abi)) info.has64 = true;
            }
        } catch (Throwable ignored) {
        }
        return info;
    }

    private static boolean is32(String abi) {
        String a = abi.toLowerCase(Locale.US);
        return a.contains("armeabi") || a.equals("x86") || a.equals("mips");
    }

    private static boolean is64(String abi) {
        String a = abi.toLowerCase(Locale.US);
        return a.equals("arm64-v8a") || a.equals("x86_64") || a.equals("mips64");
    }

    /** 宿主是否具备 32 位 guest 的 loader（取决于本 APK 是否带 armeabi-v7a 的 libblackbox.so）。 */
    public static boolean hostHas32Loader(Context ctx) {
        try {
            File dir = new File(ctx.getApplicationInfo().nativeLibraryDir);
            String path = dir.getAbsolutePath();
            boolean is32Dir = path.contains("armeabi") || (path.contains("/x86") && !path.contains("x86_64"));
            // 32 位目录 + 存在 blackbox so 才具备 32 位 guest 能力
            File so = new File(dir, "libblackbox.so");
            return is32Dir && so.exists();
        } catch (Throwable ignored) {
            return false;
        }
    }

    /**
     * 装包前准入。返回 null 表示可以继续；否则返回可直接展示的拒绝原因。
     */
    public static String hostCompatReason(Context ctx, File apk, AbiInfo info) {
        if (apk == null || !apk.isFile() || apk.length() < 4096) {
            return "APK 文件不完整（大小 " + (apk == null ? 0 : apk.length()) + " 字节），请重新选择";
        }
        boolean host64 = Process.is64Bit();
        if (info.abis.isEmpty()) {
            return null; // 纯 Java 包，位数由宿主决定
        }
        if (info.has64) {
            if (host64) return null;
            return "目标是 64 位包，但当前宿主进程是 32 位，无法装载 64 位 guest";
        }
        if (info.has32) {
            if (hostHas32Loader(ctx)) return null;
            return "目标仅含 32 位 native 库（" + info + "），本包只编了 arm64-v8a 的 libblackbox.so，"
                    + "缺少 32 位 guest loader。请改用 64 位包，或走「重打包分析 / 内存分析」路径";
        }
        return null;
    }

    /** 安装到虚拟空间，返回结构化结果。 */
    public static Outcome install(Context ctx, File apk) {
        String drain = freeSpaceText(ctx);
        long free = freeBytes(ctx.getFilesDir());
        if (free > 0 && apk.length() * 3L > free) {
            return Outcome.fail("安装", "内部存储余量不足：需约 " + (apk.length() * 3L / 1048576) + "MB，当前剩余 "
                    + (free / 1048576) + "MB（" + drain + "）");
        }
        InstallResult r;
        try {
            r = BlackBoxCore.get().installPackageAsUser(apk, 0);
        } catch (Throwable t) {
            return Outcome.fail("安装", "installPackageAsUser 抛异常：" + brief(t));
        }
        if (r == null) {
            return Outcome.fail("安装", "installPackageAsUser 返回 null（沙箱服务未就绪，检查 daemon 进程是否被系统冻结/回收）");
        }
        if (!r.success || r.packageName == null) {
            return Outcome.fail("安装", r.msg != null ? r.msg : "安装失败（无返回消息）");
        }
        return new Outcome("安装", true, r.packageName, r.msg != null ? r.msg : "ok");
    }

    /** 静默拉起虚拟进程（只跑 Application，不显示界面）。 */
    public static Outcome launch(String pkg) {
        try {
            AppConfig cfg = BlackBoxCore.getBActivityManager().initProcess(pkg, pkg, 0);
            if (cfg == null) {
                return Outcome.fail("启动", "initProcess 返回 null：虚拟进程未创建。常见原因：目标带加固（壳在 Application 内主动校验/退栈）、"
                        + "或 daemon 未响应。可改用「重打包分析」注入动态分析模块");
            }
            return new Outcome("启动", true, cfg.packageName != null ? cfg.packageName : pkg, "process=" + cfg.processName);
        } catch (Throwable t) {
            return Outcome.fail("启动", "initProcess 抛异常：" + brief(t));
        }
    }

    /** 环境诊断文本：失败时一并写入日志，避免「只显示失败」。 */
    public static String diagnose(Context ctx) {
        StringBuilder sb = new StringBuilder();
        sb.append("宿主位数：").append(Process.is64Bit() ? "64 位" : "32 位").append('\n');
        sb.append("设备 ABI：");
        String[] abis = Build.SUPPORTED_ABIS;
        if (abis != null) {
            for (int i = 0; i < abis.length; i++) {
                if (i > 0) sb.append('/');
                sb.append(abis[i]);
            }
        }
        sb.append('\n');
        sb.append("本包 native 目录：").append(safeNativeDir(ctx)).append('\n');
        sb.append("32 位 guest loader：").append(hostHas32Loader(ctx) ? "可用" : "缺失（libblackbox.so 仅 arm64-v8a）").append('\n');
        sb.append("BlackBox 上下文：").append(BlackBoxCore.getContext() != null ? "已 attach" : "未 attach").append('\n');
        sb.append("内部存储余量：").append(freeSpaceText(ctx)).append('\n');
        sb.append("Android ").append(Build.VERSION.RELEASE).append(" / API ").append(Build.VERSION.SDK_INT)
                .append(" / ").append(Build.MANUFACTURER).append(' ').append(Build.MODEL);
        return sb.toString();
    }

    private static String safeNativeDir(Context ctx) {
        try {
            return new File(ctx.getApplicationInfo().nativeLibraryDir).getAbsolutePath();
        } catch (Throwable t) {
            return "未知";
        }
    }

    public static long freeBytes(File dir) {
        try {
            return dir.getUsableSpace();
        } catch (Throwable t) {
            return -1;
        }
    }

    private static String freeSpaceText(Context ctx) {
        long f = freeBytes(ctx.getFilesDir());
        return f < 0 ? "未知" : (f / 1048576) + "MB";
    }

    /** 异常摘要：类名 + message，避免只有 stack 首行看不懂。 */
    public static String brief(Throwable t) {
        if (t == null) return "null";
        Throwable c = t;
        StringBuilder sb = new StringBuilder();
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

    /** 是否为已知的「沙箱跑不动」的加固代际（三代以上主动反调试，通常在 Application 内退栈）。 */
    public static boolean isHardPacked(int packerGen) {
        return packerGen >= 3;
    }

    public static List<String> abiList(AbiInfo info) {
        return new ArrayList<String>(info.abis);
    }
}
