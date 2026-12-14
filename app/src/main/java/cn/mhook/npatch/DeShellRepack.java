package cn.mhook.npatch;

import android.content.Context;

import java.io.File;
import java.util.List;

/**
 * 免 root 脱修重打包编排：把「静态校验点定位 → 硬编码摘要替换（可选）→ IO 重定向配置
 * → Native 校验点报告 → 反篡改计划 → 签名绕过配置注入 → 框架指纹清理 → NPatch 重打包+重签名」
 * 串成一条流水线。
 * <p>
 * 顺序要点：所有内容改动都必须发生在重签名之前；NPatch 的 patchSigBypass 是最后一步，
 * 由它产出已签名成品。
 */
public class DeShellRepack {

    public interface Progress {
        void onStep(String step, String detail);
    }

    public static class Result {
        public File apk;
        public File workDir;
        public String report;
        public List<String> staticHits;
        public List<String> digests;
        public List<NativeCheckPatch.LibHit> nativeHits;
        public String antiTamper;
    }

    /**
     * @param level        sigBypass 级别 1..4（3 = Extreme，常规免 root 改包用这档）
     * @param fromHex      dex 内硬编码签名摘要（可为 null，表示不改常量）
     * @param toHex        替换目标摘要（与 fromHex 等长）
     */
    public static Result run(Context ctx, File target, File outDir, int level,
                             String fromHex, String toHex, Progress cb) throws Exception {
        Result r = new Result();
        File work = new File(ctx.getCacheDir(), "deshell_" + System.currentTimeMillis());
        if (!work.exists()) work.mkdirs();
        r.workDir = work;
        if (outDir == null) outDir = new File(work, "out");
        if (!outDir.exists()) outDir.mkdirs();

        StringBuilder log = new StringBuilder();

        step(cb, log, "1/7 静态校验点", "扫描 dex 字符串池");
        r.staticHits = new java.util.ArrayList<String>();
        for (StaticKiller.Hit h : StaticKiller.scan(target)) r.staticHits.add(h.toString());
        r.digests = StaticKiller.hardcodedDigests(target);
        log.append("静态校验点 ").append(r.staticHits.size()).append(" 处，硬编码摘要 ")
                .append(r.digests.size()).append(" 处\n");

        step(cb, log, "2/7 硬编码摘要替换", fromHex == null ? "跳过（未指定常量）" : "等长替换");
        File cur = new File(work, "stage1.apk");
        if (fromHex != null && toHex != null && fromHex.length() == toHex.length()) {
            int n = StaticKiller.patchDexHash(target, fromHex, toHex, cur);
            log.append("替换 ").append(n).append(" 处常量\n");
            if (n == 0) {
                copy(target, cur);
                log.append("未命中，改用原包继续\n");
            }
        } else {
            copy(target, cur);
        }

        step(cb, log, "3/7 Native 校验点", "扫描 lib/*.so 符号");
        r.nativeHits = NativeCheckPatch.scan(cur);
        log.append(NativeCheckPatch.report(r.nativeHits)).append('\n');

        step(cb, log, "4/7 反篡改计划", "CRC/摘要/路径自校验");
        AntiTamperPatch.Plan plan = AntiTamperPatch.scan(cur);
        r.antiTamper = plan.report();
        log.append(r.antiTamper).append('\n');

        step(cb, log, "5/7 注入签名绕过配置", NativeBypassInjector.CFG_PATH);
        String pkg = readPackage(cur);
        String sigHex = readSelfSigHex(cur);
        File injected = new File(work, "stage2.apk");
        NativeBypassInjector.inject(cur, pkg, sigHex, level, injected);
        log.append("package=").append(pkg).append("  sig_hex 长度=").append(sigHex.length()).append('\n');

        step(cb, log, "6/7 清理框架指纹", "npatch/lspatch 命名与清单字串");
        File cleaned = new File(work, "stage3.apk");
        try {
            NpatchDeFingerprint.clean(injected, cleaned);
        } catch (Throwable t) {
            copy(injected, cleaned);
            log.append("指纹清理失败已跳过：").append(t).append('\n');
        }

        step(cb, log, "7/7 NPatch 重打包 + 重签名", "sigBypass level=" + level);
        File out = NpatchEngine.patchSigBypass(ctx, cleaned, level, outDir);
        r.apk = out;
        log.append("产出：").append(out.getAbsolutePath()).append("（")
                .append(out.length() / 1024).append("KB）\n");

        r.report = log.toString();
        return r;
    }

    private static void step(Progress cb, StringBuilder log, String name, String detail) {
        if (cb != null) cb.onStep(name, detail);
        log.append("[").append(name).append("] ").append(detail).append('\n');
    }

    private static String readPackage(File apk) {
        try (java.util.zip.ZipFile zf = new java.util.zip.ZipFile(apk)) {
            java.util.zip.ZipEntry e = zf.getEntry("AndroidManifest.xml");
            if (e == null) return "";
            byte[] m = NativeBypassInjector.readAll(zf.getInputStream(e));
            String p = AxmlPatch.findPackageName(m);
            return p == null ? "" : p;
        } catch (Throwable t) {
            return "";
        }
    }

    /** v1 签名块的 PKCS#7 里第一张证书的 DER（hex），供 sigBypass 直接使用。 */
    private static String readSelfSigHex(File apk) {
        try (java.util.zip.ZipFile zf = new java.util.zip.ZipFile(apk)) {
            java.util.Enumeration<? extends java.util.zip.ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                java.util.zip.ZipEntry e = en.nextElement();
                String up = e.getName().toUpperCase(java.util.Locale.US);
                if (!up.startsWith("META-INF/")) continue;
                if (!(up.endsWith(".RSA") || up.endsWith(".DSA") || up.endsWith(".EC"))) continue;
                byte[] pkcs7 = NativeBypassInjector.readAll(zf.getInputStream(e));
                java.security.cert.CertificateFactory cf = java.security.cert.CertificateFactory.getInstance("X.509");
                java.util.Collection<? extends java.security.cert.Certificate> certs =
                        cf.generateCertificates(new java.io.ByteArrayInputStream(pkcs7));
                for (java.security.cert.Certificate c : certs) {
                    return hex(c.getEncoded());
                }
            }
        } catch (Throwable ignored) {
        }
        return "";
    }

    private static String hex(byte[] d) {
        StringBuilder sb = new StringBuilder(d.length * 2);
        for (byte b : d) sb.append(String.format(java.util.Locale.US, "%02x", b & 0xFF));
        return sb.toString();
    }

    private static void copy(File src, File dst) throws Exception {
        java.io.FileOutputStream fos = new java.io.FileOutputStream(dst);
        try {
            java.io.FileInputStream fis = new java.io.FileInputStream(src);
            try {
                byte[] buf = new byte[65536];
                int n;
                while ((n = fis.read(buf)) != -1) fos.write(buf, 0, n);
            } finally {
                fis.close();
            }
        } finally {
            fos.close();
        }
    }
}
