package cn.mhook.npatch;

import android.content.Context;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import cn.mhook.protect.AxmlLib;
import cn.mhook.protect.ProtectEngine;

/**
 * FPA 式过签重打包（路线 B 主入口）。
 *
 * 与旧的 NPatch 路线区别：
 *   - 旧路线：靠 NPatch 的 sigBypass level 打补丁 + 重签，补丁逻辑在 native/框架层，
 *     对读 PackageInfo 自校验的包命中率低，很多包重打包后直接打不开。
 *   - 本路线：把「原始证书」写进 assets，注入一个 Provider + 签名伪造 dex，
 *     运行时直接改 PackageInfo.signatures / signingInfo，应用读到的是原签名。
 *     纯 Java 实现，不需要 Xposed、不需要 native so，兼容性最好的一档。
 *
 * 流水线：解析 → 取原证书 → 注入 Provider → 重打包 → 对齐 → 重签（v1+v2+v3）。
 */
public final class FpaRepack {

    public interface Progress {
        void onStep(String step, String detail);

        void onLog(String line);
    }

    public static final String CFG_PATH = "assets/mhook_sigforge/cfg";
    public static final String ORIG_ASSET = "assets/mhook_sigforge/o.dat";
    public static final String SO_ASSET = "assets/mhook_sigforge/fpacore.so";
    public static final String PROVIDER = "cn.mhook.sigforge.SigForgeProvider";
    public static final String FACTORY = "cn.mhook.sigforge.SigForgeFactory";
    private static final String DEX_ASSET = "sigforge.dex";

    public static class Result {
        public File apk;
        public String pkg;
        public String sigHex;
        public String sigSource;
        public String report;
        public int dexCount;
        public long size;
    }

    private FpaRepack() {
    }

    public static Result run(Context ctx, File target, File outDir, Progress cb) throws Exception {
        Result r = new Result();
        File work = new File(ctx.getCacheDir(), "fpa_" + System.currentTimeMillis());
        if (!work.exists() && !work.mkdirs()) throw new Exception("无法创建工作目录");
        if (outDir == null) outDir = new File(work, "out");
        if (!outDir.exists()) outDir.mkdirs();

        StringBuilder log = new StringBuilder();

        // 1 包名
        step(cb, log, "1/6 解析清单", target.getName());
        String pkg = readPackage(target);
        if (pkg == null || pkg.isEmpty()) throw new Exception("读取包名失败，清单可能被加密或非标准 APK");
        r.pkg = pkg;
        log.append("package=").append(pkg).append('\n');

        // 2 原始证书：v2/v3 签名块优先，回退 META-INF v1
        step(cb, log, "2/6 提取原始证书", "v2/v3 签名块 → META-INF 回退");
        String hex = ApkSigBlock.certHex(target);
        String src = "v2/v3";
        if (hex.isEmpty()) {
            hex = readV1CertHex(target);
            src = "v1";
        }
        r.sigHex = hex;
        r.sigSource = hex.isEmpty() ? "无" : src;
        if (hex.isEmpty()) {
            log.append("警告：未取到原始证书，签名伪造将失效（该包可能未签名或用了非常规签名块）\n");
        } else {
            log.append("原始证书 ").append(src).append(" DER ").append(hex.length() / 2).append(" 字节\n");
        }

        // 3 签名伪造 dex
        step(cb, log, "3/6 注入签名伪造 dex", DEX_ASSET);
        byte[] forgeDex = readAsset(ctx, DEX_ASSET);
        if (forgeDex == null || forgeDex.length < 100) {
            throw new Exception("assets/" + DEX_ASSET + " 缺失或为空（CI 的 d8 步骤未执行）");
        }
        log.append("sigforge.dex ").append(forgeDex.length / 1024).append(" KB\n");

        // 4 清单注入：appComponentFactory（早期）+ Provider（兜底）
        step(cb, log, "4/6 注入早期入口", FACTORY);
        byte[] manifest = readManifest(target);
        if (manifest == null) throw new Exception("读取 AndroidManifest.xml 失败");
        String origFactory = "";
        try {
            origFactory = AxmlLib.getAppComponentFactory(manifest);
            if (origFactory == null) origFactory = "";
        } catch (Throwable ignored) {
        }
        String auth = pkg + ".mhook.sigforge";
        try {
            manifest = AxmlLib.setAppComponentFactory(manifest, FACTORY);
            log.append("appComponentFactory → ").append(FACTORY)
               .append("（原值：").append(origFactory.isEmpty() ? "无" : origFactory).append("）\n");
            manifest = AxmlLib.addProvider(manifest, PROVIDER, auth, false);
            log.append("兜底 provider authorities=").append(auth).append('\n');
        } catch (Throwable t) {
            throw new Exception("清单注入失败：" + t);
        }

        // 5 重打包
        step(cb, log, "5/6 重打包对齐", "原包 + fpacore.so 走流式写入");
        Map<String, byte[]> assets = new HashMap<>();
        assets.put(CFG_PATH, (hex + "\n" + pkg + "\n1\n" + target.length() + "\n" + origFactory + "\n").getBytes("UTF-8"));
        List<byte[]> dexes = new ArrayList<>();
        dexes.add(forgeDex);

        Map<String, File> bigFiles = new HashMap<>();
        bigFiles.put(ORIG_ASSET, target);
        File soTmp = new File(work, "fpacore.so");
        boolean soOk = extractSelfEntry(ctx, "lib/arm64-v8a/libfpacore.so", soTmp);
        if (soOk) {
            // 写进 lib/ 而不是 assets：安装时由系统解压/映射，运行时 System.loadLibrary 直接加载，
            // 不再从 /data/.../cache 这种可写目录 dlopen，避开 vivo/OPPO 系「可写路径加载 so」的安全检测。
            bigFiles.put("lib/arm64-v8a/libfpacore.so", soTmp);
            // 同时留一份 assets 兜底：目标包若只有 32 位 lib/，arm64 的 so 不会被系统加载，
            // 这时回退到「从 assets 解到 cache 再 System.load」的老路径。
            bigFiles.put(SO_ASSET, soTmp);
            log.append("IO 重定向内核 fpacore.so ").append(soTmp.length() / 1024)
               .append(" KB → lib/arm64-v8a/\n");
        } else {
            log.append("警告：mHook 自身没有 lib/arm64-v8a/libfpacore.so，本轮只做 Java 层过签（native 校验过不去）\n");
            assets.put(CFG_PATH, (hex + "\n" + pkg + "\n0\n0\n" + origFactory + "\n").getBytes("UTF-8"));
            bigFiles.remove(ORIG_ASSET);
        }
        log.append("原包 ").append(target.length() / 1024 / 1024).append(" MB 一并打入 assets（IO 重定向要读它）\n");

        File unsigned = new File(work, "fpa_unsigned.apk");
        ProtectEngine.repackForFpa(target, unsigned, manifest, dexes, assets, bigFiles, false, new IProgress() {
            @Override
            public void log(String s) {
                if (cb != null) cb.onLog(s);
            }
        });
        r.dexCount = dexes.size() + 1;
        log.append("unsigned ").append(unsigned.length() / 1024 / 1024).append(" MB\n");

        // 6 签名
        step(cb, log, "6/6 重签名", "v1+v2+v3");
        File cert = new File(ctx.getFilesDir(), "sigforge_cert.der");
        File key = new File(ctx.getFilesDir(), "sigforge_key.pk8");
        writeAsset(ctx, "sign/mk_cert.der", cert);
        writeAsset(ctx, "sign/mk_key.pk8", key);
        if (!cert.exists() || !key.exists()) throw new Exception("内置签名密钥缺失（assets/sign/）");
        File out = new File(outDir, baseName(target.getName()) + "_fpa.apk");
        copy(unsigned, out);
        DerSignatureKey sk = new DerSignatureKey(cert, key);
        bin.mt.apksign.V2V3SchemeSigner.sign(out, sk, true, true);
        unsigned.delete();
        r.apk = out;
        r.size = out.length();
        log.append("产出 ").append(out.getName()).append(' ')
                .append(out.length() / 1024 / 1024).append(" MB\n");

        r.report = log.toString();
        return r;
    }

    // ---------- 工具 ----------

    private static void step(Progress cb, StringBuilder log, String name, String detail) {
        if (cb != null) cb.onStep(name, detail);
        log.append("[").append(name).append("] ").append(detail).append('\n');
    }

    private static String baseName(String n) {
        int i = n.lastIndexOf('.');
        return i > 0 ? n.substring(0, i) : n;
    }

    private static String readPackage(File apk) {
        try {
            byte[] m = readManifest(apk);
            return m == null ? "" : AxmlPatch.findPackageName(m);
        } catch (Throwable t) {
            return "";
        }
    }

    private static byte[] readManifest(File apk) {
        try (java.util.zip.ZipFile zf = new java.util.zip.ZipFile(apk)) {
            java.util.zip.ZipEntry e = zf.getEntry("AndroidManifest.xml");
            if (e == null) return null;
            return readAll(zf.getInputStream(e));
        } catch (Throwable t) {
            return null;
        }
    }

    private static String readV1CertHex(File apk) {
        try (java.util.zip.ZipFile zf = new java.util.zip.ZipFile(apk)) {
            java.util.Enumeration<? extends java.util.zip.ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                java.util.zip.ZipEntry e = en.nextElement();
                String up = e.getName().toUpperCase(java.util.Locale.US);
                if (!up.startsWith("META-INF/")) continue;
                if (!(up.endsWith(".RSA") || up.endsWith(".DSA") || up.endsWith(".EC"))) continue;
                byte[] pkcs7 = readAll(zf.getInputStream(e));
                java.security.cert.CertificateFactory cf =
                        java.security.cert.CertificateFactory.getInstance("X.509");
                java.util.Collection<? extends java.security.cert.Certificate> certs =
                        cf.generateCertificates(new java.io.ByteArrayInputStream(pkcs7));
                for (java.security.cert.Certificate c : certs) {
                    byte[] d = c.getEncoded();
                    StringBuilder sb = new StringBuilder(d.length * 2);
                    for (byte b : d) sb.append(String.format(java.util.Locale.US, "%02x", b & 0xFF));
                    return sb.toString();
                }
            }
        } catch (Throwable ignored) {
        }
        return "";
    }

    /** 从 mHook 自身 APK 里抽 lib/*.so（fpanative 模块编译产物会自动进 lib/）。 */
    private static boolean extractSelfEntry(Context ctx, String entry, File dst) {
        try (java.util.zip.ZipFile zf = new java.util.zip.ZipFile(ctx.getPackageCodePath())) {
            java.util.zip.ZipEntry e = zf.getEntry(entry);
            if (e == null) return false;
            try (InputStream in = zf.getInputStream(e);
                 FileOutputStream fos = new FileOutputStream(dst)) {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) != -1) fos.write(buf, 0, n);
            }
            return dst.length() > 10000;
        } catch (Throwable t) {
            return false;
        }
    }

    private static byte[] readAsset(Context ctx, String name) {
        try (InputStream in = ctx.getAssets().open(name)) {
            return readAll(in);
        } catch (Throwable t) {
            return null;
        }
    }

    private static void writeAsset(Context ctx, String name, File dst) {
        try (InputStream in = ctx.getAssets().open(name);
             FileOutputStream fos = new FileOutputStream(dst)) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) != -1) fos.write(buf, 0, n);
        } catch (Throwable ignored) {
        }
    }

    private static byte[] readAll(InputStream in) throws Exception {
        try (ByteArrayOutputStream bo = new ByteArrayOutputStream()) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) != -1) bo.write(buf, 0, n);
            return bo.toByteArray();
        }
    }

    private static void copy(File src, File dst) throws Exception {
        try (InputStream in = new java.io.FileInputStream(src);
             FileOutputStream fos = new FileOutputStream(dst)) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) != -1) fos.write(buf, 0, n);
        }
    }
}