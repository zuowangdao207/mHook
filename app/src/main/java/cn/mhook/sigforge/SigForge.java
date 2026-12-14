package cn.mhook.sigforge;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Parcel;
import android.os.Parcelable;
import android.util.Log;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;

/**
 * 运行时签名伪造内核（FPA PMSignBypass 同思路，纯 Java，不需要 Xposed / native）。
 *
 * 原理：重打包后 APK 被换成我们的证书，但应用内所有「读自己签名」的路径最终都落到
 * android.content.pm.PackageInfo。两条入口全部接管：
 *   1) PackageInfo.CREATOR —— binder 反序列化 PackageInfo 必经（PMS/PM 返回的实参）
 *   2) ApplicationPackageManager.mPM —— 直调 IPackageManager 的路径
 * 拦截后把 signatures / signingInfo.mSigningDetails.signatures 换成原始 APK 的证书，
 * 应用自校验拿到的就是「原签名」，与它内置的指纹一致。
 *
 * 配置：assets/mhook_sigforge/cfg
 *   第 1 行 原始证书 DER 的 hex（小写）
 *   第 2 行 目标包名（仅用于日志）
 */
public final class SigForge {

    private static final String TAG = "SigForge";
    private static final String CFG = "mhook_sigforge/cfg";
    private static final String ORIG_ASSET = "mhook_sigforge/o.dat";
    private static final String SO_ASSET = "mhook_sigforge/fpacore.so";

    private static volatile boolean sInstalled = false;
    private static volatile boolean sEarlyDone = false;
    private static volatile String sOrigFactory = null;
    private static Signature[] sFake = null;

    private SigForge() {
    }

    /**
     * 极早期入口：由 SigForgeFactory 的静态块调用。
     * 此刻还没有 Context，靠 reflect ActivityThread.mBoundApplication.appInfo 拿 ApplicationInfo，
     * 直接从自身 APK 的 zip 里读 assets，不经过 AssetManager。
     */
    public static void installEarly() {
        if (sEarlyDone) return;
        sEarlyDone = true;
        final long t0 = android.os.SystemClock.elapsedRealtime();
        try {
            android.content.pm.ApplicationInfo ai = selfAppInfo();
            if (ai == null) {
                Log.w(TAG, "installEarly 拿不到 ApplicationInfo，退回 Provider 路径");
                return;
            }
            String[] cfg = readCfgFromApk(new File(ai.sourceDir));
            if (cfg == null) {
                Log.w(TAG, "installEarly 无 cfg，跳过");
                return;
            }
            sOrigFactory = cfg.length > 4 ? cfg[4].trim() : "";
            String hex = cfg[0];
            String pkg = cfg.length > 1 ? cfg[1] : "";
            boolean wantIo = cfg.length > 2 && "1".equals(cfg[2]);
            long origLen = 0;
            if (cfg.length > 3) {
                try { origLen = Long.parseLong(cfg[3].trim()); } catch (Throwable ignored) {}
            }

            boolean soOk = loadFpaLib(ai);
            boolean eg = false;
            if (soOk) {
                try {
                    eg = fpa.core.NativeCalls.nativeInstallExitGuard();
                } catch (Throwable t) {
                    Log.w(TAG, "exit guard 失败: " + t);
                }
            }
            boolean io = wantIo && soOk && installIoRedirect(ai, origLen);
            if (!hex.isEmpty()) {
                byte[] der = unhex(hex);
                if (der != null && der.length >= 64) {
                    sFake = new Signature[]{new Signature(der)};
                }
            }
            boolean cr = sFake != null && hookCreator();
            installCrashLog(ai);
            String line = "early " + pkg
                    + "\n  so=" + sSoSrc + " exitGuard=" + eg
                    + "\n  io=" + io + " creator=" + cr
                    + "\n  origFactory=" + (sOrigFactory == null ? "" : sOrigFactory)
                    + "\n  cost=" + (android.os.SystemClock.elapsedRealtime() - t0) + "ms"
                    + "\n  src=" + ai.sourceDir
                    + "\n  srcLen=" + ai.sourceDir.length()
                    + "\n  dataDir=" + ai.dataDir
                    + "\n  nativeLibDir=" + ai.nativeLibraryDir
                    + "\n  extractNativeLibs=" + ((ai.flags & 0x10000000) != 0)
                    + "\n  sdk=" + android.os.Build.VERSION.SDK_INT
                    + "\n  device=" + android.os.Build.MANUFACTURER + " " + android.os.Build.MODEL
                    + (sIoDetail.isEmpty() ? "" : "\n" + sIoDetail);
            Log.i(TAG, line);
            writeBootLog(ai, line);
        } catch (Throwable t) {
            Log.e(TAG, "installEarly 失败: " + t);
        }
    }

    /**
     * 把未捕获异常写到 cache/fpa/crash.txt，同时 logcat 打一份。
     * 重打包产物闪退时，用户只要把这一份发回来就能定位，不用整份 logcat。
     */
    private static void installCrashLog(final android.content.pm.ApplicationInfo ai) {
        try {
            final Thread.UncaughtExceptionHandler prev =
                    Thread.getDefaultUncaughtExceptionHandler();
            final File out = new File(ai.dataDir, "cache/fpa/crash.txt");
            final File ext = new File(android.os.Environment.getExternalStorageDirectory(),
                    "Android/data/" + ai.packageName + "/files/mhook_crash.txt");
            Thread.setDefaultUncaughtExceptionHandler(new Thread.UncaughtExceptionHandler() {
                @Override
                public void uncaughtException(Thread t, Throwable e) {
                    try {
                        out.getParentFile().mkdirs();
                        java.io.PrintWriter pw = new java.io.PrintWriter(
                                new java.io.OutputStreamWriter(new java.io.FileOutputStream(out), "UTF-8"));
                        pw.println("time=" + new java.util.Date());
                        pw.println("thread=" + t.getName());
                        pw.println("pkg=" + ai.packageName + " proc=" + ai.processName);
                        e.printStackTrace(pw);
                        pw.close();
                        try {
                            ext.getParentFile().mkdirs();
                            java.io.PrintWriter pw2 = new java.io.PrintWriter(
                                    new java.io.OutputStreamWriter(new java.io.FileOutputStream(ext), "UTF-8"));
                            pw2.println("time=" + new java.util.Date());
                            pw2.println("thread=" + t.getName());
                            pw2.println("pkg=" + ai.packageName + " proc=" + ai.processName);
                            e.printStackTrace(pw2);
                            pw2.close();
                        } catch (Throwable ignored2) {
                        }
                        Log.e(TAG, "CRASH -> " + out.getAbsolutePath() + " / " + ext.getAbsolutePath(), e);
                    } catch (Throwable ignored) {
                    }
                    if (prev != null) prev.uncaughtException(t, e);
                }
            });
        } catch (Throwable ignored) {
        }
    }

    /**
     * 把早期安装结果落到 /sdcard/Android/data/<pkg>/files/mhook_boot.txt。
     * 重打包产物闪退时，用户拷这一个文件回来就能看出问题卡在哪一步，不必抓整份 logcat。
     */
    private static void writeBootLog(android.content.pm.ApplicationInfo ai, String text) {
        try {
            File dir = new File(android.os.Environment.getExternalStorageDirectory(),
                    "Android/data/" + ai.packageName + "/files");
            if (!dir.exists() && !dir.mkdirs()) return;
            File out = new File(dir, "mhook_boot.txt");
            java.io.PrintWriter pw = new java.io.PrintWriter(
                    new java.io.OutputStreamWriter(new java.io.FileOutputStream(out), "UTF-8"));
            pw.println("time=" + new java.util.Date());
            pw.println(text);
            pw.close();
        } catch (Throwable t) {
            Log.w(TAG, "writeBootLog 失败: " + t);
        }
    }

    /** 原 appComponentFactory 类名（可能为空），给 SigForgeFactory 做委托。 */
    public static String origFactoryName() {
        return sOrigFactory == null ? "" : sOrigFactory;
    }

    private static android.content.pm.ApplicationInfo selfAppInfo() {
        try {
            Class<?> at = Class.forName("android.app.ActivityThread");
            Method cur = at.getDeclaredMethod("currentActivityThread");
            cur.setAccessible(true);
            Object atm = cur.invoke(null);
            if (atm == null) return null;
            Field f = at.getDeclaredField("mBoundApplication");
            f.setAccessible(true);
            Object bad = f.get(atm);
            if (bad == null) return null;
            Field f2 = bad.getClass().getDeclaredField("appInfo");
            f2.setAccessible(true);
            return (android.content.pm.ApplicationInfo) f2.get(bad);
        } catch (Throwable t) {
            return null;
        }
    }

    private static String[] readCfgFromApk(File apk) {
        try (java.util.zip.ZipFile zf = new java.util.zip.ZipFile(apk)) {
            // FpaRepack 写进去的条目名是 "assets/mhook_sigforge/cfg"（ZipFile 要全路径），
            // 而 AssetManager.open 用的是 "mhook_sigforge/cfg"（不带 assets/）。
            // 这两种前缀历史上写混过，导致 early 路径永远读不到 cfg、静默跳过。
            // 现在两条都试，别再猜。
            java.util.zip.ZipEntry e = zf.getEntry("assets/" + CFG);
            if (e == null) e = zf.getEntry(CFG);
            if (e == null) {
                StringBuilder sb = new StringBuilder();
                java.util.Enumeration<? extends java.util.zip.ZipEntry> en = zf.entries();
                int k = 0;
                while (en.hasMoreElements() && k < 8) {
                    sb.append(en.nextElement().getName()).append(' ');
                    k++;
                }
                Log.w(TAG, "readCfgFromApk 找不到 " + CFG
                        + "（也试了 assets/" + CFG + "），前 8 个条目：" + sb);
                return null;
            }
            java.io.ByteArrayOutputStream bo = new java.io.ByteArrayOutputStream();
            try (java.io.InputStream in = zf.getInputStream(e)) {
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) != -1) bo.write(buf, 0, n);
            }
            String txt = new String(bo.toByteArray(), "UTF-8").trim();
            Log.i(TAG, "readCfgFromApk ok entry=" + e.getName() + " " + txt.length() + "B");
            return splitCfg(txt);
        } catch (Throwable t) {
            Log.w(TAG, "readCfgFromApk 异常: " + t);
            return null;
        }
    }

    private static void copyFromApk(File apk, String entry, File dst) throws Exception {
        long t0 = android.os.SystemClock.elapsedRealtime();
        try (java.util.zip.ZipFile zf = new java.util.zip.ZipFile(apk)) {
            java.util.zip.ZipEntry e = zf.getEntry(entry);
            if (e == null) throw new Exception("entry 不存在: " + entry);
            try (java.io.InputStream in = zf.getInputStream(e);
                 java.io.FileOutputStream fos = new java.io.FileOutputStream(dst)) {
                // STORED 条目直接传文件字节，省掉 inflate；压缩条目才走流式解压
                if (e.getMethod() == java.util.zip.ZipEntry.STORED) {
                    long size = e.getSize();
                    if (size > 0) {
                        fos.getChannel().transferFrom(java.nio.channels.Channels.newChannel(in), 0, size);
                    } else {
                        byte[] buf = new byte[1024 * 1024];
                        int n;
                        while ((n = in.read(buf)) != -1) fos.write(buf, 0, n);
                    }
                } else {
                    byte[] buf = new byte[1024 * 1024];
                    int n;
                    while ((n = in.read(buf)) != -1) fos.write(buf, 0, n);
                }
            }
        }
        dst.setReadable(true, false);
        if (dst.getName().endsWith(".so")) dst.setExecutable(true, false);
        Log.i(TAG, "copyFromApk " + entry + " " + (dst.length() / 1024 / 1024) + "MB cost="
                + (android.os.SystemClock.elapsedRealtime() - t0) + "ms");
    }

    private static long apkEntrySize(File apk, String entry) {
        try (java.util.zip.ZipFile zf = new java.util.zip.ZipFile(apk)) {
            java.util.zip.ZipEntry e = zf.getEntry(entry);
            return e == null ? -1 : e.getSize();
        } catch (Throwable t) {
            return -1;
        }
    }

    private static String[] splitCfg(String s) {
        if (s.isEmpty()) return null;
        String[] lines = s.split("\n");
        String[] out = new String[5];
        for (int i = 0; i < 5; i++) out[i] = i < lines.length ? lines[i].trim() : "";
        if (out[2].isEmpty()) out[2] = "0";
        if (out[3].isEmpty()) out[3] = "0";
        return out;
    }

    /** 无 Context 版本的 IO 重定向：ApplicationInfo 里有 sourceDir 和 dataDir 就够。 */
    private static String sIoDetail = "";
    private static boolean sSoLoaded = false;
    private static String sSoSrc = "";

    /** 加载 libfpacore.so：优先 loadLibrary（走 APK 的 lib 目录），失败回退 assets 解压。 */
    private static boolean loadFpaLib(android.content.pm.ApplicationInfo ai) {
        if (sSoLoaded) return true;
        try {
            System.loadLibrary("fpacore");
            sSoLoaded = true;
            sSoSrc = "lib";
            Log.i(TAG, "loadLibrary(fpacore) ok");
            return true;
        } catch (Throwable t1) {
            Log.w(TAG, "loadLibrary 失败，回退 assets 解压: " + t1);
        }
        try {
            File apkFile = new File(ai.sourceDir);
            File dir = new File(ai.dataDir, "cache/fpa");
            dir.mkdirs();
            File so = new File(dir, "libfpacore.so");
            long soLen = apkEntrySize(apkFile, SO_ASSET);
            if (soLen <= 0) return false;
            if (!so.exists() || so.length() != soLen) copyFromApk(apkFile, SO_ASSET, so);
            System.load(so.getAbsolutePath());
            sSoLoaded = true;
            sSoSrc = "assets";
            Log.i(TAG, "System.load(" + so.getAbsolutePath() + ") ok");
            return true;
        } catch (Throwable t) {
            Log.e(TAG, "loadFpaLib 全部失败: " + t);
            return false;
        }
    }

    private static boolean installIoRedirect(android.content.pm.ApplicationInfo ai, long wantLen) {
        try {
            String self = ai.sourceDir;
            File dir = new File(ai.dataDir, "cache/fpa");
            if (!dir.exists() && !dir.mkdirs()) return false;
            File apkFile = new File(self);

            File orig = new File(dir, "o.apk");
            long want = wantLen > 0 ? wantLen : apkEntrySize(apkFile, ORIG_ASSET);
            if (want <= 0) return false;
            if (!orig.exists() || orig.length() != want) copyFromApk(apkFile, ORIG_ASSET, orig);
            if (orig.length() != want) {
                Log.w(TAG, "原包落地不完整 " + orig.length() + "/" + want);
                return false;
            }

            if (!loadFpaLib(ai)) return false;

            String target = orig.getAbsolutePath();
            if (target.length() > self.length()) {
                Log.w(TAG, "target 比 source 长，放弃 seccomp: " + target.length() + ">" + self.length());
                return false;
            }
            boolean ok = fpa.core.NativeCalls.enable_io_redirect(self, target);
            String probe = probeSelf(self);
            sIoDetail = "  so=" + sSoSrc + " src=" + self + "\n  dst=" + target
                    + "\n  dstLen=" + target.length() + " srcLen=" + self.length()
                    + "\n  io=" + ok + " probe=" + probe;
            Log.i(TAG, "io_redirect " + ok + "\n" + sIoDetail);
            if (!ok) {
                fpa.core.NativeCalls.enable_io_redirect_dobby(self, target);
                Log.i(TAG, "io_redirect 降级 dobby");
            }
            return true;
        } catch (Throwable t) {
            Log.e(TAG, "installIoRedirect(ai) 失败: " + t);
            return false;
        }
    }

    /**
     * 自检：重定向装好后再用 ZipFile 打开壳的 sourceDir。
     * 如果 seccomp 生效，读到的其实是 o.apk，entry 数与壳不同。
     * 这条日志能一句话判定「IO 重定向到底有没有接上」，不用猜。
     */
    private static String probeSelf(String self) {
        try (java.util.zip.ZipFile zf = new java.util.zip.ZipFile(self)) {
            int n = zf.size();
            String first = "";
            java.util.Enumeration<? extends java.util.zip.ZipEntry> en = zf.entries();
            if (en.hasMoreElements()) first = en.nextElement().getName();
            return "entries=" + n + " first=" + first;
        } catch (Throwable t) {
            return "probe失败:" + t;
        }
    }

    public static void install(Context ctx) {
        if (sInstalled) return;
        sInstalled = true;
        if (sEarlyDone) {
            // early 已经装过 IO + Creator，这里只补需要 Context 的 IPackageManager 代理
            try {
                boolean b = hookPackageManager(ctx);
                Log.i(TAG, "late pm=" + b);
            } catch (Throwable t) {
                Log.w(TAG, "late pm 失败: " + t);
            }
            return;
        }
        try {
            String[] cfg = readCfg(ctx);
            if (cfg == null) return;
            String hex = cfg[0];
            String pkg = cfg.length > 1 ? cfg[1] : "";
            boolean wantIo = cfg.length > 2 && "1".equals(cfg[2]);
            long origLen = 0;
            if (cfg.length > 3) {
                try { origLen = Long.parseLong(cfg[3].trim()); } catch (Throwable ignored) {}
            }

            // 顺序关键：IO 重定向必须先于任何 APK 读取，也要先于 PM 伪造
            boolean io = false;
            if (wantIo) {
                io = installIoRedirect(ctx, origLen);
            }

            if (hex.isEmpty()) {
                Log.w(TAG, "cfg 无原始证书，" + pkg + " 跳过签名伪造");
                return;
            }
            byte[] der = unhex(hex);
            if (der == null || der.length < 64) {
                Log.w(TAG, "原始证书解析失败 len=" + (der == null ? -1 : der.length));
                return;
            }
            sFake = new Signature[]{new Signature(der)};
            boolean a = hookCreator();
            boolean b = hookPackageManager(ctx);
            Log.i(TAG, pkg + " 签名伪造已装载 creator=" + a + " pm=" + b + " io=" + io
                    + " cert=" + sha256Short(der));
        } catch (Throwable t) {
            Log.e(TAG, "install 失败: " + t);
        }
    }

    // ---------- 入口 0：native IO 重定向（让应用物理读到原 APK） ----------

    /**
     * 把「本补丁包 APK 路径」在 openat 层改写成 cache 下的原 APK。
     * 目标应用的 native 代码自己去 open 自己的 apk 算摘要时，读到的是原始文件 → 摘要、签名全对。
     *
     * 约束：target 路径长度必须 <= source（native 侧原地覆写 path 缓冲区）。
     * source = /data/app/~~<22>==/<pkg>-<22>==/base.apk ≈ len(pkg)+67
     * target = /data/user/0/<pkg>/cache/fpa/o.apk      ≈ len(pkg)+27
     * 恒成立。
     */
    private static boolean installIoRedirect(Context ctx, long wantLen) {
        try {
            String self = ctx.getApplicationInfo().sourceDir;
            File dir = new File(ctx.getCacheDir(), "fpa");
            if (!dir.exists() && !dir.mkdirs()) {
                Log.w(TAG, "创建 " + dir + " 失败");
                return false;
            }
            File orig = new File(dir, "o.apk");
            long want = wantLen > 0 ? wantLen : assetSize(ctx, ORIG_ASSET);
            if (want <= 0) {
                Log.w(TAG, "无 " + ORIG_ASSET + "，跳过 IO 重定向");
                return false;
            }
            if (!orig.exists() || orig.length() != want) {
                copyAsset(ctx, ORIG_ASSET, orig);
            }
            if (orig.length() != want) {
                Log.w(TAG, "原 APK 落地不完整 " + orig.length() + "/" + want);
                return false;
            }

            File so = new File(dir, "libfpacore.so");
            long soLen = assetSize(ctx, SO_ASSET);
            if (soLen <= 0) {
                Log.w(TAG, "无 " + SO_ASSET + "，跳过 IO 重定向");
                return false;
            }
            if (!so.exists() || so.length() != soLen) {
                copyAsset(ctx, SO_ASSET, so);
            }
            System.load(so.getAbsolutePath());

            String target = orig.getAbsolutePath();
            if (target.length() > self.length()) {
                Log.w(TAG, "target 比 source 长，seccomp 改写会越界，放弃: "
                        + target.length() + " > " + self.length());
                return false;
            }
            boolean ok = fpa.core.NativeCalls.enable_io_redirect(self, target);
            Log.i(TAG, "io_redirect " + ok + "\n  src=" + self + "\n  dst=" + target);
            if (!ok) {
                // seccomp 被禁（部分 ROM / 容器）时退到 dobby inline hook
                fpa.core.NativeCalls.enable_io_redirect_dobby(self, target);
                Log.i(TAG, "io_redirect 降级到 dobby");
            }
            return true;
        } catch (Throwable t) {
            Log.e(TAG, "installIoRedirect 失败: " + t);
            return false;
        }
    }

    /** 压缩条目的 available() 不准，用 openFd 拿真实长度（未压缩时可用），失败再逐字节数。 */
    private static long assetSize(Context ctx, String name) {
        try {
            android.content.res.AssetFileDescriptor fd = ctx.getAssets().openFd(name);
            long n = fd.getLength();
            fd.close();
            if (n > 0) return n;
        } catch (Throwable ignored) {
        }
        try (java.io.InputStream in = ctx.getAssets().open(name)) {
            byte[] buf = new byte[65536];
            long n = 0;
            int r;
            while ((r = in.read(buf)) != -1) n += r;
            return n;
        } catch (Throwable t) {
            return -1;
        }
    }

    private static void copyAsset(Context ctx, String name, File dst) throws Exception {
        try (java.io.InputStream in = ctx.getAssets().open(name);
             java.io.FileOutputStream fos = new java.io.FileOutputStream(dst)) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) != -1) fos.write(buf, 0, n);
        }
        dst.setReadable(true, false);
        dst.setExecutable(true, false);
    }

    // ---------- 入口 1：Parcelable.Creator ----------

    private static boolean hookCreator() {
        try {
            Field f = PackageInfo.class.getField("CREATOR");
            Object old = f.get(null);
            if (!(old instanceof Parcelable.Creator)) return false;
            @SuppressWarnings("unchecked")
            final Parcelable.Creator<PackageInfo> orig = (Parcelable.Creator<PackageInfo>) old;
            Parcelable.Creator<PackageInfo> proxy = new Parcelable.Creator<PackageInfo>() {
                @Override
                public PackageInfo createFromParcel(Parcel p) {
                    PackageInfo pi = orig.createFromParcel(p);
                    patch(pi);
                    return pi;
                }

                @Override
                public PackageInfo[] newArray(int n) {
                    return orig.newArray(n);
                }
            };
            return setStaticFinal(f, proxy);
        } catch (Throwable t) {
            Log.w(TAG, "hookCreator: " + t);
            return false;
        }
    }

    // ---------- 入口 2：ApplicationPackageManager.mPM ----------

    private static boolean hookPackageManager(Context ctx) {
        try {
            PackageManager pm = ctx.getPackageManager();
            Field f = pm.getClass().getDeclaredField("mPM");
            f.setAccessible(true);
            final Object orig = f.get(pm);
            if (orig == null) return false;
            Class<?> iface = Class.forName("android.content.pm.IPackageManager");
            Object proxy = Proxy.newProxyInstance(iface.getClassLoader(),
                    new Class<?>[]{iface}, new InvocationHandler() {
                        @Override
                        public Object invoke(Object p, Method m, Object[] a) throws Throwable {
                            Object r;
                            try {
                                r = m.invoke(orig, a);
                            } catch (java.lang.reflect.InvocationTargetException e) {
                                throw e.getCause() != null ? e.getCause() : e;
                            }
                            if (r instanceof PackageInfo) {
                                patch((PackageInfo) r);
                            } else if (r instanceof PackageInfo[]) {
                                for (PackageInfo pi : (PackageInfo[]) r) patch(pi);
                            }
                            return r;
                        }
                    });
            if (setInstanceFinal(f, pm, proxy)) return true;
            // 退一步：改 ActivityThread.sPackageManager（影响后续新建的 Context）
            return setActivityThreadPM(proxy);
        } catch (Throwable t) {
            Log.w(TAG, "hookPackageManager: " + t);
            return false;
        }
    }

    private static boolean setActivityThreadPM(Object proxy) {
        try {
            Class<?> at = Class.forName("android.app.ActivityThread");
            Field f = at.getDeclaredField("sPackageManager");
            f.setAccessible(true);
            f.set(null, proxy);
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    // ---------- 修补 PackageInfo ----------

    private static void patch(PackageInfo pi) {
        if (pi == null || sFake == null) return;
        try {
            pi.signatures = sFake;
        } catch (Throwable ignored) {
        }
        try {
            if (pi.signingInfo != null) {
                Field sf = pi.signingInfo.getClass().getDeclaredField("mSigningDetails");
                sf.setAccessible(true);
                Object sd = sf.get(pi.signingInfo);
                if (sd != null) {
                    Field sig = sd.getClass().getField("signatures");
                    setInstanceFinal(sig, sd, sFake);
                }
            }
        } catch (Throwable ignored) {
        }
    }

    // ---------- 反射写 final ----------

    private static boolean setStaticFinal(Field f, Object v) {
        try {
            f.setAccessible(true);
            f.set(null, v);
            return true;
        } catch (Throwable ignored) {
        }
        try {
            Class<?> u = Class.forName("sun.misc.Unsafe");
            Field uf = u.getDeclaredField("theUnsafe");
            uf.setAccessible(true);
            Object unsafe = uf.get(null);
            Method base = u.getMethod("staticFieldBase", Field.class);
            Method off = u.getMethod("staticFieldOffset", Field.class);
            Method put = u.getMethod("putObject", Object.class, long.class, Object.class);
            Object b = base.invoke(unsafe, f);
            long o = (Long) off.invoke(unsafe, f);
            put.invoke(unsafe, b, o, v);
            return true;
        } catch (Throwable t) {
            Log.w(TAG, "setStaticFinal " + f.getName() + ": " + t);
            return false;
        }
    }

    private static boolean setInstanceFinal(Field f, Object target, Object v) {
        try {
            f.setAccessible(true);
            f.set(target, v);
            return true;
        } catch (Throwable ignored) {
        }
        try {
            Class<?> u = Class.forName("sun.misc.Unsafe");
            Field uf = u.getDeclaredField("theUnsafe");
            uf.setAccessible(true);
            Object unsafe = uf.get(null);
            Method off = u.getMethod("objectFieldOffset", Field.class);
            Method put = u.getMethod("putObject", Object.class, long.class, Object.class);
            long o = (Long) off.invoke(unsafe, f);
            put.invoke(unsafe, target, o, v);
            return true;
        } catch (Throwable t) {
            Log.w(TAG, "setInstanceFinal " + f.getName() + ": " + t);
            return false;
        }
    }

    // ---------- 工具 ----------

    private static String[] readCfg(Context ctx) {
        try (InputStream in = ctx.getAssets().open(CFG)) {
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) != -1) bo.write(buf, 0, n);
            String s = new String(bo.toByteArray(), "UTF-8").trim();
            return splitCfg(s);
        } catch (Throwable t) {
            return null;
        }
    }

    private static byte[] unhex(String s) {
        int n = s.length();
        if (n % 2 != 0) return null;
        byte[] out = new byte[n / 2];
        for (int i = 0; i < n / 2; i++) {
            int hi = Character.digit(s.charAt(i * 2), 16);
            int lo = Character.digit(s.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) return null;
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static String sha256Short(byte[] d) {
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            byte[] h = md.digest(d);
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 8; i++) sb.append(String.format(java.util.Locale.US, "%02x", h[i] & 0xFF));
            return sb.toString();
        } catch (Throwable t) {
            return "?";
        }
    }
}