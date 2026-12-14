package cn.mhook.mhook.xposed.dump;

import android.content.Context;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * 签名强度检测（纯静态，免 root）。
 * <p>
 * 判定思路对齐 SRPatch / SRPatch-X（KhunHtetzNaing/SRPatch-X，核心 libSRPatch 由 LingXing 的
 * com.lingxing.srpatch 提供）的三层绕过面：PMS hook / IO hook / SVC hook，
 * 再叠加 mHook 自身的硬编码哈希与内存完整性判定，输出 Lv.1~Lv.4：
 * <pre>
 * Lv.1 仅 Java 层 PackageManager 取签名        → PMS hook 即可
 * Lv.2 自行读 APK / 解析 META-INF 签名         → 需 IO hook（路径重定向到原包副本）
 * Lv.3 安装来源校验 / SigningInfo / checkSignatures → 需 SVC hook（系统调用层拦截）
 * Lv.4 硬编码签名哈希 / Native 完整性 / VMP 加固 → 免 root 只能重打包改逻辑
 * </pre>
 * 加固厂商指纹复用 {@link PackerDetector}（特征源 moyuwa/ApkCheckPack）。
 */
public class SignatureStrengthAnalyzer {

    /** v2 签名块 ID / v3 签名块 ID / v3.1 签名块 ID */
    private static final int ID_V2 = 0x7109871a;
    private static final int ID_V3 = 0xf05368c0;
    private static final int ID_V31 = 0x1b93ad61;
    private static final String SIG_BLOCK_MAGIC = "APK Sig Block 42";

    public static class Report {
        public String apkPath = "";
        public boolean v1, v2, v3, v31;
        public int level = 1;
        public String signerDn = "";
        public String signerSha256 = "";
        public String certAlgo = "";
        public boolean pmsLayer;
        public boolean ioLayer;
        public boolean svcLayer;
        public boolean hardLayer;
        public boolean hardcodedHash;
        public boolean nativeGuard;
        public String packerName = "";
        public int packerGen = 0;
        public final List<String> findings = new ArrayList<String>();
        public final List<String> hashSamples = new ArrayList<String>();

        public String levelName() {
            switch (level) {
                case 1:
                    return "Lv.1 · 弱（仅 Java 层取签名）";
                case 2:
                    return "Lv.2 · 中（自读 APK 校验）";
                case 3:
                    return "Lv.3 · 强（安装来源 + SigningInfo 交叉校验）";
                case 4:
                    return "Lv.4 · 极强（硬编码哈希 / Native 完整性）";
                default:
                    return "Lv.?";
            }
        }

        public String scheme() {
            StringBuilder sb = new StringBuilder();
            if (v1) sb.append("v1 ");
            if (v2) sb.append("v2 ");
            if (v3) sb.append("v3 ");
            if (v31) sb.append("v3.1 ");
            return sb.length() == 0 ? "无（异常：未检出任何签名方案）" : sb.toString().trim();
        }
    }

    // ============ 校验面特征（dex string 池里的方法名 / 常量） ============

    private static final String[] PMS_NEEDLES = {
            "getSignatures", "GET_SIGNATURES", "getPackageInfo", "signatures", "getSignature"
    };
    private static final String[] IO_NEEDLES = {
            "getPackageArchiveInfo", "getArchiveSignatures", "META-INF/", "CERT.RSA", "CERT.SF"
    };
    private static final String[] SVC_NEEDLES = {
            "getInstallerPackageName", "GET_SIGNING_CERTIFICATES", "getApkContentsSigners",
            "getSigningInfo", "checkSignatures", "getPackageCertificates",
            "getInstallSourceInfo", "getInstallSource", "hasMultipleSigners"
    };
    private static final String[] NATIVE_GUARD_HINTS = {
            "integrit", "secshell", "protect", "libmsaoaidsec", "libnesec", "libjiagu",
            "libshella", "libDexHelper", "libmobisec", "libkwscr", "libkwsgmain"
    };

    public static Report analyze(Context ctx, String apkPath) {
        Report r = new Report();
        r.apkPath = apkPath;
        if (apkPath == null || !new File(apkPath).isFile()) {
            r.findings.add("APK 路径无效：无法读取文件");
            return r;
        }

        Set<String> names = new LinkedHashSet<String>();
        byte[] dex = null;
        try (ZipFile zf = new ZipFile(apkPath)) {
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                names.add(e.getName());
            }
            dex = readDexBlob(zf);
        } catch (Throwable t) {
            r.findings.add("解包失败：" + t);
        }

        // ---- 签名方案 ----
        boolean hasManifest = false;
        String v1Block = null;
        for (String n : names) {
            String up = n.toUpperCase(Locale.US);
            if (!up.startsWith("META-INF/")) continue;
            if (up.endsWith(".RSA") || up.endsWith(".DSA") || up.endsWith(".EC")) {
                r.v1 = true;
                if (v1Block == null) v1Block = n;
            } else if (up.endsWith("MANIFEST.MF") || up.endsWith(".SF")) {
                hasManifest = true;
            }
        }
        if (!r.v1 && hasManifest) r.v1 = true;

        try {
            int ids = readSigningBlockIds(new File(apkPath));
            r.v2 = (ids & 0x1) != 0;
            r.v3 = (ids & 0x2) != 0;
            r.v31 = (ids & 0x4) != 0;
        } catch (Throwable ignored) {
        }

        // ---- 证书信息（v1 能解 PKCS#7 才有 DN/摘要）----
        if (v1Block != null) {
            try (ZipFile zf = new ZipFile(apkPath)) {
                ZipEntry e = zf.getEntry(v1Block);
                if (e != null) {
                    try (InputStream in = zf.getInputStream(e)) {
                        CertificateFactory cf = CertificateFactory.getInstance("X.509");
                        Collection<? extends java.security.cert.Certificate> certs = cf.generateCertificates(in);
                        for (java.security.cert.Certificate c : certs) {
                            if (c instanceof X509Certificate) {
                                X509Certificate x = (X509Certificate) c;
                                r.signerDn = x.getSubjectDN().getName();
                                r.certAlgo = x.getSigAlgName();
                                r.signerSha256 = sha256Hex(x.getEncoded());
                                break;
                            }
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
        }

        // ---- 校验面扫描 ----
        if (dex != null && dex.length > 0) {
            r.pmsLayer = hitAny(dex, PMS_NEEDLES, r.findings, "Java PMS 取签名");
            r.ioLayer = hitAny(dex, IO_NEEDLES, r.findings, "自读 APK / 解析 META-INF");
            r.svcLayer = hitAny(dex, SVC_NEEDLES, r.findings, "安装来源 / SigningInfo / checkSignatures");
            r.hardcodedHash = scanHardcodedHash(dex, r.hashSamples);
            if (r.hardcodedHash) r.findings.add("命中硬编码签名哈希（dex 字符串池）");
        } else {
            r.findings.add("未取到 dex 内容，校验面按未知处理");
            r.pmsLayer = true;
        }

        // ---- Native 完整性 / 加固 ----
        for (String n : names) {
            String low = n.toLowerCase(Locale.US);
            if (!low.startsWith("lib/") || !low.endsWith(".so")) continue;
            for (String h : NATIVE_GUARD_HINTS) {
                if (low.contains(h)) {
                    r.nativeGuard = true;
                    r.findings.add("Native 校验库：" + n);
                    break;
                }
            }
        }
        try {
            PackerDetector.Result pr = PackerDetector.detectResult(ctx, apkPath);
            if (pr != null) {
                r.packerName = pr.name;
                r.packerGen = pr.gen;
                if (pr.gen >= 3) r.nativeGuard = true;
            }
        } catch (Throwable ignored) {
        }
        r.hardLayer = r.hardcodedHash || r.nativeGuard;

        // ---- 定级 ----
        int lv = 1;
        if (r.ioLayer) lv = 2;
        if (r.svcLayer) lv = 3;
        if (r.hardLayer || r.packerGen >= 4) lv = 4;
        r.level = lv;
        return r;
    }

    /** 生成可读报告。 */
    public static String report(Report r) {
        if (r == null) return "签名强度：未分析";
        StringBuilder sb = new StringBuilder();
        sb.append("签名方案：").append(r.scheme()).append("\n");
        sb.append("签名强度：").append(r.levelName()).append("\n");
        if (r.certAlgo.length() > 0) sb.append("证书算法：").append(r.certAlgo).append("\n");
        if (r.signerDn.length() > 0) sb.append("证书主体：").append(r.signerDn).append("\n");
        if (r.signerSha256.length() > 0) sb.append("证书SHA-256：").append(r.signerSha256).append("\n");
        if (r.packerName.length() > 0) sb.append("加固方案：").append(r.packerName)
                .append("（代际 ").append(r.packerGen).append("）\n");
        sb.append("\n遇到过的校验面：\n");
        sb.append("  ").append(r.pmsLayer ? "[x]" : "[ ]").append(" Java PMS 取签名（Lv.1）\n");
        sb.append("  ").append(r.ioLayer ? "[x]" : "[ ]").append(" 自读 APK / META-INF 校验（Lv.2）\n");
        sb.append("  ").append(r.svcLayer ? "[x]" : "[ ]").append(" 安装来源 / SigningInfo 交叉校验（Lv.3）\n");
        sb.append("  ").append(r.hardcodedHash ? "[x]" : "[ ]").append(" 硬编码签名哈希\n");
        sb.append("  ").append(r.nativeGuard ? "[x]" : "[ ]").append(" Native 完整性 / 加固保护\n");
        if (r.hashSamples.size() > 0) {
            sb.append("\n硬编码哈希样本：\n");
            for (String s : r.hashSamples) sb.append("  ").append(s).append("\n");
        }
        if (r.findings.size() > 0) {
            sb.append("\n命中明细：\n");
            for (String f : r.findings) sb.append("  · ").append(f).append("\n");
        }
        sb.append("\n处置建议：\n");
        switch (r.level) {
            case 1:
                sb.append("  · Xposed：SignBypass Lv.1 足够（hook PackageManager 返回原签名）\n");
                sb.append("  · 免root：NPatch sigBypass 重打包即可落地");
                break;
            case 2:
                sb.append("  · Xposed：SignBypass Lv.2（叠加 getPackageArchiveInfo + IO 重定向）\n");
                sb.append("  · 免root：NPatch sigBypass Lv.3 重打包，内置 IO 重定向到原包副本");
                break;
            case 3:
                sb.append("  · Xposed：SignBypass Lv.3（SigningInfo / installer 一并改写）\n");
                sb.append("  · 免root：NPatch sigBypass Lv.3 重打包 + 关闭目标自校验入口");
                break;
            case 4:
                sb.append("  · Xposed：SignBypass Lv.4（签名一致性 + 证书链校验一并接管）\n");
                sb.append("  · 免root：只能重打包改逻辑（定位硬编码哈希常量替换 / VMP 函数无法静态还原）");
                break;
            default:
                sb.append("  · 未知");
        }
        return sb.toString();
    }

    // ============ 内部工具 ============

    private static boolean hitAny(byte[] dex, String[] needles, List<String> out, String label) {
        boolean hit = false;
        for (String n : needles) {
            if (contains(dex, n)) {
                hit = true;
                out.add(label + "：" + n);
            }
        }
        return hit;
    }

    private static boolean contains(byte[] hay, String needle) {
        byte[] pat = new byte[needle.length()];
        for (int i = 0; i < pat.length; i++) pat[i] = (byte) needle.charAt(i);
        return indexOf(hay, pat) >= 0;
    }

    private static int indexOf(byte[] hay, byte[] pat) {
        if (pat.length == 0 || hay.length < pat.length) return -1;
        outer:
        for (int i = 0; i <= hay.length - pat.length; i++) {
            for (int j = 0; j < pat.length; j++) {
                if (hay[i + j] != pat[j]) continue outer;
            }
            return i;
        }
        return -1;
    }

    /** 提取 dex 中长度 >= 32 的连续 hex 串（32/40/64/128 位），视为硬编码摘要。 */
    private static boolean scanHardcodedHash(byte[] dex, List<String> samples) {
        boolean hit = false;
        int runStart = -1;
        int runLen = 0;
        for (int i = 0; i <= dex.length; i++) {
            boolean hex = i < dex.length && isHex(dex[i]);
            if (hex) {
                if (runLen == 0) runStart = i;
                runLen++;
            } else {
                if (runLen >= 32) {
                    String s = new String(dex, runStart, Math.min(runLen, 140));
                    if (samples.size() < 5) samples.add(s.length() > 80 ? s.substring(0, 80) + "…" : s);
                    hit = true;
                }
                runLen = 0;
            }
        }
        return hit;
    }

    private static boolean isHex(byte b) {
        return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F');
    }

    private static byte[] readDexBlob(ZipFile zf) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            Enumeration<? extends ZipEntry> en = zf.entries();
            long total = 0;
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (!e.getName().matches("classes\\d*\\.dex")) continue;
                if (total > (64L << 20)) break;
                try (InputStream in = zf.getInputStream(e)) {
                    byte[] buf = new byte[65536];
                    int n;
                    while ((n = in.read(buf)) != -1) {
                        bos.write(buf, 0, n);
                        total += n;
                        if (total > (64L << 20)) break;
                    }
                }
            }
            return bos.size() > 0 ? bos.toByteArray() : null;
        } catch (Throwable t) {
            return null;
        }
    }

    /**
     * 解析 APK Signing Block，返回位掩码：1=v2，2=v3，4=v3.1。
     * 结构：blockSize(8) | pairs{ len(8) id(4) value } | blockSize(8) | magic(16)
     */
    private static int readSigningBlockIds(File apk) {
        try {
            long len = apk.length();
            if (len < 1024) return 0;
            byte[] tail = readTail(apk, (int) Math.min(len, 1 << 18));
            byte[] magicPat = SIG_BLOCK_MAGIC.getBytes("US-ASCII");
            int magic = lastIndexOf(tail, magicPat);
            if (magic < 16) return 0;
            long blockSize = readLongLE(tail, magic - 8, tail.length);
            if (blockSize < 0) return 0;
            long blockStart = (long) magic - blockSize - 8;
            if (blockStart < 0) {
                // 块头落在 tail 之外，扩大读取窗口
                tail = readTail(apk, (int) Math.min(len, 4 << 20));
                magic = lastIndexOf(tail, magicPat);
                if (magic < 16) return 0;
                blockSize = readLongLE(tail, magic - 8, tail.length);
                if (blockSize < 0) return 0;
                blockStart = (long) magic - blockSize - 8;
                if (blockStart < 0) return 0;
            }
            int p = (int) blockStart + 8;
            int end = magic;
            int ids = 0;
            while (p + 12 <= end) {
                long pairLen = readLongLE(tail, p, tail.length);
                if (pairLen < 4 || pairLen > (long) (end - p)) break;
                int id = readIntLE(tail, p + 8, tail.length);
                if (id == ID_V2) ids |= 0x1;
                else if (id == ID_V3) ids |= 0x2;
                else if (id == ID_V31) ids |= 0x4;
                p += 8 + (int) pairLen;
            }
            return ids;
        } catch (Throwable t) {
            return 0;
        }
    }

    private static byte[] readTail(File apk, int n) throws java.io.IOException {
        byte[] b = new byte[n];
        try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(apk, "r")) {
            raf.seek(apk.length() - n);
            raf.readFully(b);
        }
        return b;
    }

    private static long readLongLE(byte[] b, int off, int limit) {
        if (off < 0 || off + 8 > limit) return -1;
        long v = 0;
        for (int i = 0; i < 8; i++) v |= ((long) (b[off + i] & 0xFF)) << (8 * i);
        return v;
    }

    private static int readIntLE(byte[] b, int off, int limit) {
        if (off < 0 || off + 4 > limit) return -1;
        int v = 0;
        for (int i = 0; i < 4; i++) v |= (b[off + i] & 0xFF) << (8 * i);
        return v;
    }

    private static int lastIndexOf(byte[] hay, byte[] pat) {
        for (int i = hay.length - pat.length; i >= 0; i--) {
            boolean ok = true;
            for (int j = 0; j < pat.length; j++) {
                if (hay[i + j] != pat[j]) {
                    ok = false;
                    break;
                }
            }
            if (ok) return i;
        }
        return -1;
    }

    private static String sha256Hex(byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] d = md.digest(data);
            StringBuilder sb = new StringBuilder(d.length * 2);
            for (byte b : d) sb.append(String.format(Locale.US, "%02x", b & 0xFF));
            return sb.toString();
        } catch (Throwable t) {
            return "";
        }
    }

}
