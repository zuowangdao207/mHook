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

    /** 安装到虚拟空间，返回结构化结果；失败时附带 so 预抽取结果与 logcat 关键行。 */
    public static Outcome install(Context ctx, File apk) {
        long free = freeBytes(ctx.getFilesDir());
        if (free > 0 && apk.length() * 3L > free) {
            return Outcome.fail("安装", "内部存储余量不足：需约 " + (apk.length() * 3L / 1048576) + "MB，当前剩余 "
                    + (free / 1048576) + "MB");
        }

        // 1) 宿主 PM 预解析：区分「目标 APK 本身解析不了」与「黑盒内部失败」
        String hostParseErr = null;
        String pkg = null;
        boolean hostParsed = false;
        try {
            android.content.pm.PackageInfo pi = ctx.getPackageManager()
                    .getPackageArchiveInfo(apk.getAbsolutePath(), 0);
            if (pi != null) {
                pkg = pi.packageName;
                hostParsed = true;
            }
        } catch (Throwable t) {
            hostParseErr = brief(t);
        }
        if (!hostParsed) {
            // Android 11+ 起 resources.arsc / manifest 必须未压缩才可解析：重写一份 STORED 版本再解析
            File norm = normalizeForParse(apk);
            if (norm != null) {
                try {
                    android.content.pm.PackageInfo pi2 = ctx.getPackageManager()
                            .getPackageArchiveInfo(norm.getAbsolutePath(), 0);
                    if (pi2 != null) {
                        pkg = pi2.packageName;
                        hostParsed = true;
                        apk = norm;
                    }
                } catch (Throwable ignored) {
                }
            }
        }
        if (pkg == null) {
            pkg = guessPackage(apk);
        }
        if (pkg == null) {
            return Outcome.fail("解析", "宿主 PackageManager 解析失败，且 AXML 里也取不到包名"
                    + (hostParseErr != null ? "（" + hostParseErr + "）" : "")
                    + "：该 APK 在 Android " + Build.VERSION.SDK_INT + " 上不可解析（拆分包/清单加密/坏包）");
        }

        // 2) 预抽取 native 库：CopyExecutor 里 copyNativeLib 抛异常是 "install apk error." 的主因，
        //    先把 lib/<abi>/*.so 落到虚拟 lib 目录，CopyExecutor 命中「已存在且大小相同」就会跳过。
        int preSo = preExtractNativeLibs(apk, pkg);

        InstallResult r = tryInstall(apk);
        String failMsg = null;
        if (r == null) {
            failMsg = "installPackageAsUser 返回 null（daemon 未就绪/被系统冻结）";
        } else if (!r.success || r.packageName == null) {
            failMsg = r.msg != null ? r.msg : "安装失败（无返回消息）";
        }
        if (failMsg == null) {
            return new Outcome("安装", true, r.packageName, (r.msg != null ? r.msg : "ok")
                    + (preSo > 0 ? " | 预抽取 " + preSo + " 个 so" : ""));
        }

        // 3) 清残留后重试一次（部分失败会留下半个包，直接把目录占死）
        String tail = captureLog(pkg);
        try {
            BlackBoxCore.get().uninstallPackageAsUser(pkg, 0);
        } catch (Throwable ignored) {
        }
        InstallResult r2 = tryInstall(apk);
        if (r2 != null && r2.success && r2.packageName != null) {
            return new Outcome("安装", true, r2.packageName, "首次失败(" + failMsg + ")，清理残留后重试成功"
                    + (preSo > 0 ? " | 预抽取 " + preSo + " 个 so" : ""));
        }

        StringBuilder sb = new StringBuilder(failMsg);
        if (preSo > 0) sb.append(" | 已预抽取 ").append(preSo).append(" 个 so");
        if (hostParseErr != null) sb.append(" | 宿主解析异常：").append(hostParseErr);
        if (r2 != null && r2.msg != null && !r2.msg.equals(failMsg)) sb.append(" | 重试：").append(r2.msg);
        if (tail.length() > 0) sb.append("\nlogcat：\n").append(tail);
        return new Outcome("安装", false, pkg, sb.toString());
    }

    /**
     * 重写一份 `resources.arsc` / `AndroidManifest.xml` 未压缩（STORED）的副本。
     * Android 11+ 的 PackageParser 对压缩的 arsc 直接判不可解析，getPackageArchiveInfo 返回 null；
     * 沙箱装包只解析签名与组件，不做签名校验，所以这种改写不影响装包。
     */
    public static File normalizeForParse(File apk) {
        File out = new File(apk.getParentFile(), apk.getName().replace(".apk", "") + "_norm.apk");
        try {
            java.util.zip.ZipFile zf = new java.util.zip.ZipFile(apk);
            java.util.zip.ZipOutputStream zos = new java.util.zip.ZipOutputStream(
                    new java.io.FileOutputStream(out));
            try {
                java.util.Enumeration<? extends java.util.zip.ZipEntry> en = zf.entries();
                while (en.hasMoreElements()) {
                    java.util.zip.ZipEntry e = en.nextElement();
                    boolean store = "resources.arsc".equals(e.getName())
                            || "AndroidManifest.xml".equals(e.getName());
                    java.util.zip.ZipEntry ne;
                    if (store) {
                        if (e.getSize() < 0 || e.getCrc() < 0) continue; // 不可靠的 STORED，跳过该条目
                        ne = new java.util.zip.ZipEntry(e.getName());
                        ne.setMethod(java.util.zip.ZipEntry.STORED);
                        ne.setSize(e.getSize());
                        ne.setCompressedSize(e.getSize());
                        ne.setCrc(e.getCrc());
                        ne.setTime(e.getTime());
                    } else {
                        ne = new java.util.zip.ZipEntry(e.getName());
                        ne.setMethod(java.util.zip.ZipEntry.DEFLATED);
                        ne.setTime(e.getTime());
                    }
                    zos.putNextEntry(ne);
                    // 流式拷贝：大 APK 的 assets/so 不整块读进堆，避免 OOM 中断
                    java.io.InputStream in = zf.getInputStream(e);
                    try {
                        byte[] buf = new byte[65536];
                        int n;
                        while ((n = in.read(buf)) != -1) zos.write(buf, 0, n);
                    } finally {
                        try { in.close(); } catch (Throwable ignored) { }
                    }
                    zos.closeEntry();
                }
            } finally {
                try { zos.close(); } catch (Throwable ignored) { }
                try { zf.close(); } catch (Throwable ignored) { }
            }
            return out.length() > 4096 ? out : null;
        } catch (Throwable t) {
            try { out.delete(); } catch (Throwable ignored) { }
            return null;
        }
    }

    private static InstallResult tryInstall(File apk) {
        try {
            return BlackBoxCore.get().installPackageAsUser(apk, 0);
        } catch (Throwable t) {
            InstallResult r = new InstallResult();
            r.success = false;
            r.msg = "installPackageAsUser 抛异常：" + brief(t);
            return r;
        }
    }

    /**
     * 把目标 APK 的 lib/<abi>/*.so 预拷贝进虚拟 lib 目录。返回拷贝个数。
     * 目的：CopyExecutor 的 copyNativeLib 在部分 OEM/加固包上会抛异常，导致「install apk error.」，
     * 而它对「同名且大小相同」的文件是直接跳过，因此提前落盘即可绕开。
     */
    public static int preExtractNativeLibs(File apk, String pkg) {
        if (pkg == null || pkg.length() == 0) return 0;
        File libDir;
        try {
            libDir = top.niunaijun.blackbox.core.env.BEnvironment.getAppLibDir(pkg);
        } catch (Throwable t) {
            return 0;
        }
        if (libDir == null) return 0;
        try {
            if (!libDir.exists() && !libDir.mkdirs()) return 0;
        } catch (Throwable t) {
            return 0;
        }
        int copied = 0;
        String[] prefer = Process.is64Bit()
                ? new String[]{"arm64-v8a", "armeabi-v7a", "armeabi"}
                : new String[]{"armeabi-v7a", "armeabi", "arm64-v8a"};
        try (java.util.zip.ZipFile zf = new java.util.zip.ZipFile(apk)) {
            for (String abi : prefer) {
                java.util.Enumeration<? extends java.util.zip.ZipEntry> en = zf.entries();
                boolean any = false;
                while (en.hasMoreElements()) {
                    java.util.zip.ZipEntry e = en.nextElement();
                    String name = e.getName();
                    if (!name.startsWith("lib/" + abi + "/") || !name.endsWith(".so")) continue;
                    any = true;
                    String so = name.substring(name.lastIndexOf('/') + 1);
                    File dst = new File(libDir, so);
                    if (dst.exists() && dst.length() == e.getSize()) continue;
                    java.io.InputStream in = zf.getInputStream(e);
                    java.io.FileOutputStream fos = new java.io.FileOutputStream(dst);
                    try {
                        byte[] buf = new byte[65536];
                        int n;
                        while ((n = in.read(buf)) != -1) fos.write(buf, 0, n);
                        copied++;
                    } finally {
                        try { in.close(); } catch (Throwable ignored) { }
                        try { fos.close(); } catch (Throwable ignored) { }
                    }
                }
                if (any) break;
            }
        } catch (Throwable ignored) {
        }
        return copied;
    }

    /** 抓本进程可读的 logcat（同 UID 的 BlackBox Slog 都能读到），筛黑盒相关行。 */
    public static String captureLog(String pkg) {
        try {
            java.lang.Process p = Runtime.getRuntime().exec(new String[]{"logcat", "-d", "-v", "time", "-t", "1200"});
            java.io.BufferedReader br = new java.io.BufferedReader(
                    new java.io.InputStreamReader(p.getInputStream()));
            java.util.List<String> p1 = new java.util.ArrayList<>();   // 装包执行链，最关键
            java.util.List<String> p2 = new java.util.ArrayList<>();   // 异常栈
            java.util.List<String> p3 = new java.util.ArrayList<>();   // 其它
            StringBuilder all = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) {
                if (pkg != null && line.contains(pkg)) {
                    all.append(line).append('\n');
                }
                boolean executor = line.contains("BPackageInstallerService")
                        || line.contains("CopyExecutor") || line.contains("Executor exec");
                boolean oom = line.contains("OutOfMemory") || line.contains("Exception")
                        || line.contains("Error:") || line.contains("Caused by")
                        || line.contains("VirtualM") || line.contains("BPackageManagerService")
                        || line.contains("PackageParser") || line.contains("niunaijun");
                boolean extra = line.contains("Slog") || line.contains("install");
                if (executor) p1.add(line);
                else if (oom) p2.add(line);
                else if (extra) p3.add(line);
            }
            try { br.close(); } catch (Throwable ignored) { }
            try { p.destroy(); } catch (Throwable ignored) { }

            // 完整 logcat 落盘：手机上看不全也复制不了时，直接读这个文件
            String path = null;
            try {
                java.io.File dir = new java.io.File(BlackBoxCore.getContext().getFilesDir(), "sandbox_log");
                dir.mkdirs();
                java.io.File f = new java.io.File(dir, "last_logcat.txt");
                java.io.FileOutputStream fos = new java.io.FileOutputStream(f);
                try {
                    fos.write(all.toString().getBytes("UTF-8"));
                } finally {
                    fos.close();
                }
                path = f.getAbsolutePath();
            } catch (Throwable ignored) { }

            StringBuilder sb = new StringBuilder();
            int budget = 10;
            for (String l : p1) {
                if (budget-- <= 0) break;
                sb.append(l).append('\n');
            }
            for (String l : p2) {
                if (budget-- <= 0) break;
                sb.append(l).append('\n');
            }
            for (String l : p3) {
                if (budget-- <= 0) break;
                sb.append(l).append('\n');
            }
            if (all.length() == 0) sb.append("（logcat 无相关行）\n");
            if (path != null) sb.append("完整日志：").append(path).append('\n');
            return sb.toString().trim();
        } catch (Throwable t) {
            return "logcat 读取失败：" + brief(t);
        }
    }

    /** guest 进程里是否有 dump_log.txt —— 有就说明虚拟应用确实进了 Application.onCreate。 */
    public static boolean guestReachedApplication(File outDir) {
        try {
            File f = new File(outDir, "dump_log.txt");
            return f.exists() && f.length() > 0;
        } catch (Throwable t) {
            return false;
        }
    }

    /** 用 ps 看 guest 进程还在不在（同 UID 可读，无需 root）。 */
    public static String guestProcessState(String pkg) {
        try {
            java.lang.Process p = Runtime.getRuntime().exec(new String[]{"ps", "-A"});
            java.io.BufferedReader br = new java.io.BufferedReader(
                    new java.io.InputStreamReader(p.getInputStream()));
            StringBuilder hit = new StringBuilder();
            String line;
            String hostPrefix = null;
            try {
                hostPrefix = BlackBoxCore.getHostPkg() + ":p";
            } catch (Throwable ignored) { }
            while ((line = br.readLine()) != null) {
                // guest 跑的是宿主进程名 :p0/:p1…，只 grep 目标包名永远查不到
                boolean isGuestProc = (hostPrefix != null && line.contains(hostPrefix))
                        || (pkg != null && line.contains(pkg));
                if (isGuestProc) hit.append(line.trim()).append('\n');
            }
            try { br.close(); } catch (Throwable ignored) { }
            try { p.destroy(); } catch (Throwable ignored) { }
            return hit.length() == 0 ? "guest 进程不存在（已退出或从未创建）" : hit.toString().trim();
        } catch (Throwable t) {
            return "ps 读取失败：" + t.getClass().getSimpleName();
        }
    }

    /** guest 崩溃/装载相关 logcat 尾部：FATAL / AndroidRuntime / 黑盒 / 目标包名。 */
    public static String guestLogTail(String pkg) {
        try {
            java.lang.Process p = Runtime.getRuntime().exec(new String[]{"logcat", "-d", "-v", "time", "-t", "600"});
            java.io.BufferedReader br = new java.io.BufferedReader(
                    new java.io.InputStreamReader(p.getInputStream()));
            java.util.List<String> fatal = new java.util.ArrayList<>();
            java.util.List<String> other = new java.util.ArrayList<>();
            String line;
            while ((line = br.readLine()) != null) {
                boolean isFatal = line.contains("FATAL") || line.contains("AndroidRuntime")
                        || line.contains("Caused by") || line.contains("Exception");
                boolean isGuest = (pkg != null && line.contains(pkg))
                        || line.contains("VirtualM") || line.contains("niunaijun")
                        || line.contains("blackbox") || line.contains("BProcessManagerService")
                        || line.contains("BActivityManagerService") || line.contains("BActivityThread")
                        || line.contains("init bUid") || line.contains("bindApplication")
                        || line.contains("scheduleBindApplication") || line.contains("handleBindApplication");
                if (isFatal && isGuest) fatal.add(line);
                else if (isGuest) other.add(line);
            }
            try { br.close(); } catch (Throwable ignored) { }
            try { p.destroy(); } catch (Throwable ignored) { }
            StringBuilder sb = new StringBuilder();
            int budget = 16;
            for (String l : fatal) {
                if (budget-- <= 0) break;
                sb.append(l).append('\n');
            }
            for (String l : other) {
                if (budget-- <= 0) break;
                sb.append(l).append('\n');
            }
            if (sb.length() == 0) sb.append("（无 guest 相关行）\n");
            return sb.toString().trim();
        } catch (Throwable t) {
            return "logcat 读取失败：" + brief(t);
        }
    }

    /** 从 AndroidManifest.xml 取包名（宿主 PM 解析不出来时的兜底）。 */
    public static String guessPackage(File apk) {
        try (java.util.zip.ZipFile zf = new java.util.zip.ZipFile(apk)) {
            java.util.zip.ZipEntry e = zf.getEntry("AndroidManifest.xml");
            if (e == null) return null;
            byte[] m = readAll(zf.getInputStream(e));
            if (m == null) return null;
            return cn.mhook.npatch.AxmlPatch.findPackageName(m);
        } catch (Throwable t) {
            return null;
        }
    }

    private static byte[] readAll(java.io.InputStream in) {
        try {
            java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
            return bos.toByteArray();
        } catch (Throwable t) {
            return null;
        } finally {
            try { in.close(); } catch (Throwable ignored) { }
        }
    }

    /** 静默拉起虚拟进程（只跑 Application，不显示界面）。 */
    public static Outcome launch(String pkg) {
        try {
            // initProcess 只完成「进程创建 + binder attach」，不会走 bindApplication，
            // 所以 Application.onCreate 不会执行 —— 这也是之前 0 dex 的直接原因。
            // 必须再调 launchApk / startActivity，AMS 才会 scheduleBindApplication。
            AppConfig cfg = BlackBoxCore.getBActivityManager().initProcess(pkg, pkg, 0);
            if (cfg == null) {
                return Outcome.fail("启动", "initProcess 返回 null：虚拟进程未创建（stub provider 未响应 binder）");
            }
            // 显式触发 Application.onCreate：不依赖 launcher activity 解析
            // （API 34 反射构造的 Package 没有组件表，getLaunchIntentForPackage 大概率返回 null）
            boolean bound = false;
            try {
                bound = BlackBoxCore.get().bindApplication(pkg, pkg, 0);
            } catch (Throwable t) {
                bound = false;
            }
            boolean launched = false;
            try {
                launched = BlackBoxCore.get().launchApk(pkg, 0);
            } catch (Throwable t) {
                launched = false;
            }
            if (!launched) {
                try {
                    android.content.Intent li = BlackBoxCore.getBPackageManager()
                            .getLaunchIntentForPackage(pkg, 0);
                    if (li != null) {
                        BlackBoxCore.get().startActivity(li, 0);
                        launched = true;
                    }
                } catch (Throwable ignored) { }
            }
            String bindTail = captureBindLog(pkg);
            String msg = "process=" + cfg.processName + ", bindApplication=" + bound + ", launchApk=" + launched
                    + (bindTail.isEmpty() ? "" : "\n启动链日志：\n" + bindTail);
            if (!bound && !launched) {
                msg += "（两条触发路径都失败：guest 的 Application 不会创建）";
            }
            return new Outcome("启动", true, cfg.packageName != null ? cfg.packageName : pkg, msg);
        } catch (Throwable t) {
            return Outcome.fail("启动", "启动抛异常：" + brief(t));
        }
    }

    /** guest 崩溃缓冲区：优先读 logcat -b crash，读不到退回 main 里第一个 FATAL 起的整段栈。 */
    public static String crashBuffer(String pkg) {
        StringBuilder out = new StringBuilder();
        try {
            java.lang.Process p = Runtime.getRuntime().exec(new String[]{"logcat", "-d", "-b", "crash", "-v", "time"});
            java.io.BufferedReader br = new java.io.BufferedReader(new java.io.InputStreamReader(p.getInputStream()));
            String line;
            int kept = 0;
            while ((line = br.readLine()) != null) {
                if (kept >= 40) break;
                if (line.contains("FATAL") || line.contains("Process:") || line.contains("Caused by")
                        || line.contains("\tat ") || line.contains("Exception:")
                        || line.contains("Fatal signal") || line.contains("SIGSEGV")
                        || line.contains("SIGABRT") || line.contains("Abort message")
                        || line.contains("DEBUG   :") || line.contains("libMTProtect")
                        || (pkg != null && line.contains(pkg))) {
                    out.append(line).append('\n');
                    kept++;
                }
            }
            try { br.close(); } catch (Throwable ignored) { }
            try { p.destroy(); } catch (Throwable ignored) { }
        } catch (Throwable ignored) { }
        if (out.length() > 0) return out.toString().trim();
        // crash 缓冲区读不到（部分 ROM 限制）：从 main 里抓第一个 FATAL 起的连续栈
        try {
            java.lang.Process p = Runtime.getRuntime().exec(new String[]{"logcat", "-d", "-v", "time", "-t", "800"});
            java.io.BufferedReader br = new java.io.BufferedReader(new java.io.InputStreamReader(p.getInputStream()));
            java.util.List<String> all = new java.util.ArrayList<>();
            String line;
            while ((line = br.readLine()) != null) all.add(line);
            try { br.close(); } catch (Throwable ignored) { }
            try { p.destroy(); } catch (Throwable ignored) { }
            int fatalIdx = -1;
            for (int i = 0; i < all.size(); i++) {
                String l = all.get(i);
                if (l.contains("FATAL EXCEPTION") || l.contains("E AndroidRuntime")) { fatalIdx = i; break; }
            }
            if (fatalIdx < 0) {
                for (int i = 0; i < all.size(); i++) {
                    if (all.get(i).contains("AndroidRuntime")) { fatalIdx = Math.max(0, i - 2); break; }
                }
            }
            if (fatalIdx < 0) {
                // 没有 Java FATAL 时，退化抓 native 崩溃（Fatal signal / Abort message / DEBUG :）
                StringBuilder nb = new StringBuilder();
                int kept = 0;
                for (String l : all) {
                    if (kept >= 25) break;
                    if (l.contains("Fatal signal") || l.contains("Abort message") || l.contains("DEBUG   :")
                            || l.contains("SIGSEGV") || l.contains("SIGABRT") || l.contains("libMTProtect")
                            || l.contains("libjiagu") || l.contains("libprotect")) {
                        nb.append(l).append('\n');
                        kept++;
                    }
                }
                return nb.toString().trim();
            }
            StringBuilder sb = new StringBuilder();
            for (int i = fatalIdx; i < all.size() && i < fatalIdx + 40; i++) sb.append(all.get(i)).append('\n');
            return sb.toString().trim();
        } catch (Throwable t) {
            return "";
        }
    }

    /** 只抓启动链相关行：AMS / BActivityThread / bind 阶段。 */
    public static String captureBindLog(String pkg) {
        try {
            java.lang.Process p = Runtime.getRuntime().exec(new String[]{"logcat", "-d", "-v", "time", "-t", "400"});
            java.io.BufferedReader br = new java.io.BufferedReader(
                    new java.io.InputStreamReader(p.getInputStream()));
            java.util.List<String> hits = new java.util.ArrayList<>();
            String line;
            while ((line = br.readLine()) != null) {
                if (line.contains("BActivityManagerService") || line.contains("BActivityThread")
                        || line.contains("BProcessManagerService") || line.contains("init bUid")
                        || line.contains("bindApplication") || line.contains("scheduleBindApplication")
                        || line.contains("handleBindApplication") || line.contains("makeApplication")
                        || (pkg != null && line.contains(pkg) && line.contains("BlackBox"))) {
                    hits.add(line);
                }
            }
            try { br.close(); } catch (Throwable ignored) { }
            try { p.destroy(); } catch (Throwable ignored) { }
            StringBuilder sb = new StringBuilder();
            int startIdx = Math.max(0, hits.size() - 10);
            for (int i = startIdx; i < hits.size(); i++) sb.append(hits.get(i)).append('\n');
            return sb.toString().trim();
        } catch (Throwable t) {
            return "";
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
