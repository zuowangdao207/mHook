package cn.mhook.npatch;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * 静态签名校验点定位与等长常量替换（对应 SRPatch-X 的「硬编码哈希」面）。
 * <p>
 * 两类动作：
 * 1) scan：扫 dex 字符串池，命中签名校验相关方法名/常量，输出可疑点；
 * 2) patchDexHash：把 dex 里等长的签名摘要常量（32/40/64/128 位 hex）原地替换成新签名摘要。
 *    hex 长度相同 → 直接替换字节即可，不改 dex 结构，省掉重排 string_ids 的风险。
 */
public class StaticKiller {

    private static final String[] NEEDLES = {
            "getSignatures", "GET_SIGNATURES", "getPackageInfo", "getPackageArchiveInfo",
            "getInstallerPackageName", "GET_SIGNING_CERTIFICATES", "getApkContentsSigners",
            "getSigningInfo", "checkSignatures", "getPackageCertificates", "signatureDigest",
            "SHA-256", "SHA-1", "MessageDigest", "checkSignature"
    };

    public static class Hit {
        public String dex;
        public String needle;
        public int offset;

        public Hit(String dex, String needle, int offset) {
            this.dex = dex;
            this.needle = needle;
            this.offset = offset;
        }

        @Override
        public String toString() {
            return dex + " @" + Integer.toHexString(offset) + "  " + needle;
        }
    }

    /** 扫 dex 字符串池，返回命中的校验点。 */
    public static List<Hit> scan(File apk) {
        List<Hit> hits = new ArrayList<Hit>();
        try (ZipFile zf = new ZipFile(apk)) {
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (!e.getName().matches("classes\\d*\\.dex")) continue;
                byte[] dex = readAll(zf.getInputStream(e));
                for (String n : NEEDLES) {
                    int at = indexOf(dex, n.getBytes("US-ASCII"));
                    if (at >= 0) hits.add(new Hit(e.getName(), n, at));
                }
            }
        } catch (Throwable ignored) {
        }
        return hits;
    }

    /** 统计 dex 内等长硬编码摘要（32/40/64/128 位 hex）。 */
    public static List<String> hardcodedDigests(File apk) {
        List<String> out = new ArrayList<String>();
        try (ZipFile zf = new ZipFile(apk)) {
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (!e.getName().matches("classes\\d*\\.dex")) continue;
                byte[] dex = readAll(zf.getInputStream(e));
                collectHexRuns(dex, out);
            }
        } catch (Throwable ignored) {
        }
        return out;
    }

    /**
     * 把 dex 里 fromHex 常量等长替换为 toHex，重写 APK 到 out。
     * 长度不等或未命中时不改，返回替换次数。
     */
    public static int patchDexHash(File apk, String fromHex, String toHex, File out) throws Exception {
        if (fromHex == null || toHex == null || fromHex.length() != toHex.length()) {
            throw new IllegalArgumentException("等长替换要求 from/to 长度一致");
        }
        int replaced = 0;
        byte[] from = fromHex.getBytes("US-ASCII");
        byte[] to = toHex.getBytes("US-ASCII");
        ZipFile zf = new ZipFile(apk);
        ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(out));
        try {
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                byte[] data = readAll(zf.getInputStream(e));
                if (e.getName().matches("classes\\d*\\.dex")) {
                    int n = replaceAll(data, from, to);
                    replaced += n;
                }
                ZipEntry ne = new ZipEntry(e.getName());
                ne.setTime(e.getTime());
                zos.putNextEntry(ne);
                zos.write(data);
                zos.closeEntry();
            }
        } finally {
            try {
                zos.close();
            } catch (Throwable ignored) {
            }
            try {
                zf.close();
            } catch (Throwable ignored) {
            }
        }
        return replaced;
    }

    public static int replaceAll(byte[] data, byte[] from, byte[] to) {
        if (from.length != to.length || from.length == 0) return 0;
        int n = 0;
        int at = indexOf(data, from);
        while (at >= 0) {
            System.arraycopy(to, 0, data, at, to.length);
            n++;
            at = indexOf(data, from, at + to.length);
        }
        return n;
    }

    private static void collectHexRuns(byte[] dex, List<String> out) {
        int start = -1;
        int len = 0;
        for (int i = 0; i <= dex.length; i++) {
            boolean hex = i < dex.length && isHex(dex[i]);
            if (hex) {
                if (len == 0) start = i;
                len++;
            } else {
                if (len >= 32 && out.size() < 20) {
                    out.add(new String(dex, start, Math.min(len, 128)));
                }
                len = 0;
            }
        }
    }

    private static boolean isHex(byte b) {
        return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F');
    }

    private static int indexOf(byte[] hay, byte[] pat) {
        return indexOf(hay, pat, 0);
    }

    private static int indexOf(byte[] hay, byte[] pat, int from) {
        if (pat.length == 0 || hay.length < pat.length) return -1;
        outer:
        for (int i = Math.max(0, from); i <= hay.length - pat.length; i++) {
            for (int j = 0; j < pat.length; j++) {
                if (hay[i + j] != pat[j]) continue outer;
            }
            return i;
        }
        return -1;
    }

    private static byte[] readAll(InputStream in) throws Exception {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
            return bos.toByteArray();
        } finally {
            try {
                in.close();
            } catch (Throwable ignored) {
            }
        }
    }

    static byte[] readFile(File f) throws Exception {
        InputStream in = new FileInputStream(f);
        return readAll(in);
    }
}
