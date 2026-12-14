package cn.mhook.npatch;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.RandomAccessFile;
import java.security.cert.CertificateFactory;

/**
 * 从 APK Signing Block 里取签名证书（v2 / v3 都覆盖）。
 *
 * 定位签名块：
 *   APK 布局是 [zip entries][APK Sig Block][Central Directory][EOCD]，
 *   签名块不在文件尾（magic 后面还有 CD 和 EOCD）。所以：
 *     1) 尾部找 EOCD "PK\5\6"（最多回退 64KB+22）
 *     2) EOCD+16 读 cdOffset
 *     3) magic 在 cdOffset-16，尾部 blockSize 在 cdOffset-24
 *     4) 块首 = cdOffset - 8 - blockSize（size 字段不含自身 8 字节）
 *
 * 取证书：不解析 signer/signedData 的三层嵌套（结构细、易踩坑），
 * 直接在块内扫「以 30 82 开头的长 SEQUENCE」，用 X509 CertificateFactory
 * 真解一次，第一个能解出证书的就是 v2 的签名证书。
 * 这样对 v2 / v3 / v3.1 / 厂商私有块都通用。
 */
public final class ApkSigBlock {

    private static final byte[] MAGIC = "APK Sig Block 42".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    private static final byte[] EOCD = new byte[]{0x50, 0x4b, 0x05, 0x06};
    private static final long MAX_BLOCK = 8L * 1024 * 1024;

    private ApkSigBlock() {
    }

    public static byte[] firstCertificate(File apk) {
        try (RandomAccessFile raf = new RandomAccessFile(apk, "r")) {
            long len = raf.length();
            if (len < 128) return null;
            long eocd = findEocd(raf, len);
            if (eocd < 0) return null;
            raf.seek(eocd + 16);
            long cdOffset = readIntLE(raf) & 0xFFFFFFFFL;
            if (cdOffset <= 0 || cdOffset >= len) return null;

            long magicPos = cdOffset - 16;
            if (magicPos < 0) return null;
            raf.seek(magicPos);
            byte[] m = new byte[16];
            raf.readFully(m);
            for (int i = 0; i < 16; i++) if (m[i] != MAGIC[i]) return null;

            raf.seek(cdOffset - 24);
            long blockSize = readLongLE(raf);
            long start = cdOffset - 8 - blockSize;
            if (start < 0 || blockSize <= 0 || blockSize > MAX_BLOCK) return null;

            byte[] block = new byte[(int) (cdOffset - start)];
            raf.seek(start);
            raf.readFully(block);
            return scanCert(block);
        } catch (Throwable t) {
            return null;
        }
    }

    private static byte[] scanCert(byte[] block) {
        CertificateFactory cf;
        try {
            cf = CertificateFactory.getInstance("X.509");
        } catch (Throwable t) {
            return null;
        }
        for (int i = 0; i + 6 < block.length; i++) {
            if ((block[i] & 0xFF) != 0x30) continue;
            if ((block[i + 1] & 0xFF) != 0x82) continue;
            int ln = ((block[i + 2] & 0xFF) << 8) | (block[i + 3] & 0xFF);
            int total = 4 + ln;
            if (total < 300 || total > 16384 || i + total > block.length) continue;
            if ((block[i + 4] & 0xFF) != 0x30) continue;
            byte[] der = new byte[total];
            System.arraycopy(block, i, der, 0, total);
            try {
                cf.generateCertificate(new ByteArrayInputStream(der));
                return der;
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    private static long findEocd(RandomAccessFile raf, long len) throws Exception {
        long max = Math.min(len, 65557 + 22);
        byte[] tail = new byte[(int) max];
        raf.seek(len - max);
        raf.readFully(tail);
        for (int i = tail.length - 22; i >= 0; i--) {
            if (tail[i] == EOCD[0] && tail[i + 1] == EOCD[1]
                    && tail[i + 2] == EOCD[2] && tail[i + 3] == EOCD[3]) {
                // 校验 comment 长度自洽，避免命中 zip 内容里的假 EOCD
                int clen = ((tail[i + 20] & 0xFF) | ((tail[i + 21] & 0xFF) << 8));
                if (len - max + i + 22 + clen == len) return len - max + i;
            }
        }
        return -1;
    }

    private static long readLongLE(RandomAccessFile raf) throws Exception {
        long v = 0;
        for (int i = 0; i < 8; i++) v |= ((long) (raf.read() & 0xff)) << (8 * i);
        return v;
    }

    private static int readIntLE(RandomAccessFile raf) throws Exception {
        int v = 0;
        for (int i = 0; i < 4; i++) v |= (raf.read() & 0xff) << (8 * i);
        return v;
    }

    /** 证书 DER → hex（小写），失败返回空串。 */
    public static String certHex(File apk) {
        byte[] d = firstCertificate(apk);
        if (d == null) return "";
        StringBuilder sb = new StringBuilder(d.length * 2);
        for (byte b : d) sb.append(String.format(java.util.Locale.US, "%02x", b & 0xFF));
        return sb.toString();
    }

    /**
     * 同样逻辑的纯内容版本：已知整份 APK 字节时使用（沙箱/多 dex 场景）。
     */
    public static String certHex(byte[] apk) {
        try {
            File tmp = File.createTempFile("apsig", ".apk");
            try (java.io.FileOutputStream fos = new java.io.FileOutputStream(tmp)) {
                fos.write(apk);
            }
            String h = certHex(tmp);
            tmp.delete();
            return h;
        } catch (Throwable t) {
            return "";
        }
    }
}