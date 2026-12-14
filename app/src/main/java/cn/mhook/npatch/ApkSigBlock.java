package cn.mhook.npatch;

import java.io.File;
import java.io.RandomAccessFile;

/**
 * APK Signing Block（v2 / v3）解析：取出签名块里的第一张证书 DER。
 *
 * 现代 APK 基本都是 v2/v3 签名，META-INF 下没有 .RSA，DeShellRepack.readSelfSigHex 会读空。
 * 过签要伪造「原签名」，拿不到原证书整条链路就是空的，所以这里直接解二进制块。
 *
 * 结构（官方 apksig）：
 *   [uint64 blockSize][id-value pairs...][uint64 blockSize]["APK Sig Block 42"]
 *   pair: uint64 len(含 id+value) + uint32 id + value
 *   id: 0x7109871a = v2, 0xf05368c0 = v3
 *   v2/v3 value: uint32 len(signers) + signer[]
 *   signer: uint32 len(signedData) + signedData + ...（v3 后面多 minSDK/maxSDK，不影响前两段）
 *   signedData: uint32 len(digests) + digests + uint32 len(certificates) + cert[]
 *   cert: uint32 len + DER
 */
public final class ApkSigBlock {

    private static final byte[] MAGIC = "APK Sig Block 42".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
    private static final int ID_V2 = 0x7109871a;
    private static final int ID_V3 = 0xf05368c0;

    private ApkSigBlock() {
    }

    /** v2 优先，其次 v3；都没有返回 null。 */
    public static byte[] firstCertificate(File apk) {
        try (RandomAccessFile raf = new RandomAccessFile(apk, "r")) {
            long len = raf.length();
            if (len < 32) return null;
            if (!hasMagic(raf, len)) return null;
            long sizeFieldOff = len - 24;
            raf.seek(sizeFieldOff);
            long blockSize = readLongLE(raf);
            long blockStart = sizeFieldOff - blockSize;
            if (blockStart < 0) return null;

            byte[] v3 = null;
            long pos = blockStart;
            while (pos < sizeFieldOff) {
                raf.seek(pos);
                long pairLen = readLongLE(raf);
                if (pairLen < 4 || pos + 8 + pairLen > sizeFieldOff) break;
                int id = readIntLE(raf);
                long valueLen = pairLen - 4;
                long valueOff = pos + 12;
                if (id == ID_V2) {
                    byte[] d = parseSignerCerts(raf, valueOff, valueLen);
                    if (d != null) return d;
                } else if (id == ID_V3) {
                    v3 = parseSignerCerts(raf, valueOff, valueLen);
                }
                pos += 8 + pairLen;
            }
            return v3;
        } catch (Throwable t) {
            return null;
        }
    }

    private static boolean hasMagic(RandomAccessFile raf, long len) throws Exception {
        raf.seek(len - 16);
        byte[] m = new byte[16];
        raf.readFully(m);
        for (int i = 0; i < 16; i++) if (m[i] != MAGIC[i]) return false;
        return true;
    }

    private static byte[] parseSignerCerts(RandomAccessFile raf, long valueOff, long valueLen) throws Exception {
        raf.seek(valueOff);
        long signersLen = readIntLE(raf) & 0xFFFFFFFFL;
        if (signersLen <= 0 || signersLen > valueLen) return null;
        // 第一个 signer
        long signedDataLen = readIntLE(raf) & 0xFFFFFFFFL;
        if (signedDataLen <= 0) return null;
        long signedDataStart = raf.getFilePointer();
        // digests
        long digestsLen = readIntLE(raf) & 0xFFFFFFFFL;
        long p = signedDataStart + 4 + digestsLen;
        raf.seek(p);
        long certsLen = readIntLE(raf) & 0xFFFFFFFFL;
        if (certsLen <= 0) return null;
        long certLen = readIntLE(raf) & 0xFFFFFFFFL;
        if (certLen <= 0 || certLen > 65536) return null;
        byte[] der = new byte[(int) certLen];
        raf.readFully(der);
        return der;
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
}