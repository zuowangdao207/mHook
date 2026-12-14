package cn.mhook.npatch;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Native 侧签名/完整性校验点定位（对应 SRPatch-X 的 Native 面与 ZenPatch 的原生校验处理）。
 * <p>
 * 不尝试直接改 so 指令（重定位/CRC 风险高），只做「定位 + 出报告 + 给 hook 目标」：
 * 扫 lib/arm64-v8a/*.so 的字符串表，命中 OpenSSL 摘要验签与自校验常见符号，
 * 输出可交给 Xposed / inline hook 的函数名清单。
 */
public class NativeCheckPatch {

    private static final String[] SYMBOLS = {
            "EVP_DigestVerify", "EVP_DigestVerifyInit", "EVP_DigestVerifyFinal",
            "EVP_DigestUpdate", "EVP_DigestFinal",
            "signatureCheck", "checkSignature", "verifySignature", "SignatureVerify",
            "apkSignature", "getApkSignature", "antiTamper", "integrityCheck",
            "AAssetManager_open", "__system_property_get"
    };

    public static class LibHit {
        public final String lib;
        public final List<String> symbols = new ArrayList<String>();

        public LibHit(String lib) {
            this.lib = lib;
        }

        @Override
        public String toString() {
            StringBuilder sb = new StringBuilder(lib).append(": ");
            for (int i = 0; i < symbols.size(); i++) {
                if (i > 0) sb.append(", ");
                sb.append(symbols.get(i));
            }
            return sb.toString();
        }
    }

    public static List<LibHit> scan(File apk) {
        List<LibHit> hits = new ArrayList<LibHit>();
        try (ZipFile zf = new ZipFile(apk)) {
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                String n = e.getName();
                if (!n.startsWith("lib/") || !n.endsWith(".so")) continue;
                byte[] so = readAll(zf.getInputStream(e));
                if (so == null || so.length == 0) continue;
                LibHit hit = null;
                for (String s : SYMBOLS) {
                    if (indexOf(so, s.getBytes("US-ASCII")) >= 0) {
                        if (hit == null) hit = new LibHit(n);
                        hit.symbols.add(s);
                    }
                }
                if (hit != null) hits.add(hit);
            }
        } catch (Throwable ignored) {
        }
        return hits;
    }

    public static String report(List<LibHit> hits) {
        if (hits == null || hits.isEmpty()) return "Native 校验点：未命中（无 OpenSSL 验签 / 自校验符号）";
        StringBuilder sb = new StringBuilder("Native 校验点：\n");
        for (LibHit h : hits) sb.append("  · ").append(h.toString()).append("\n");
        sb.append("处置：可对上述函数做 inline hook 返回正版校验结果；直接改 so 需同步修正文件校验");
        return sb.toString();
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

    private static byte[] readAll(InputStream in) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
            return bos.toByteArray();
        } catch (Throwable t) {
            return null;
        } finally {
            try {
                in.close();
            } catch (Throwable ignored) {
            }
        }
    }
}
