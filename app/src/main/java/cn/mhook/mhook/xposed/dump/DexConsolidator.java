package cn.mhook.mhook.xposed.dump;

import java.io.File;
import java.io.FileInputStream;
import java.security.MessageDigest;
import java.util.Iterator;
import java.util.List;
import java.util.zip.Adler32;
import org.apache.commons.codec.digest.MessageDigestAlgorithms;

/* loaded from: /tmp/out219/classes.dex */
public class DexConsolidator {
    private static final int HDR = 112;

    private static int le32(byte[] bArr, int i) {
        return ((bArr[i + 3] & 255) << 24) | (bArr[i] & 255) | ((bArr[i + 1] & 255) << 8) | ((bArr[i + 2] & 255) << 16);
    }

    private static void putInt(byte[] bArr, int i, int i2) {
        bArr[i] = (byte) (i2 & 255);
        bArr[i + 1] = (byte) ((i2 >> 8) & 255);
        bArr[i + 2] = (byte) ((i2 >> 16) & 255);
        bArr[i + 3] = (byte) ((i2 >> 24) & 255);
    }

    private static boolean isDex(byte[] bArr) {
        byte b2;
        return bArr != null && bArr.length >= 8 && bArr[0] == 100 && bArr[1] == 101 && bArr[2] == 120 && bArr[3] == 10 && bArr[4] == 48 && bArr[7] == 0 && (b2 = bArr[5]) >= 51 && b2 <= 57;
    }

    private static String sha256(byte[] bArr, int i) {
        try {
            MessageDigest messageDigest = MessageDigest.getInstance(MessageDigestAlgorithms.SHA_256);
            messageDigest.update(bArr, i, bArr.length - i);
            StringBuilder sb = new StringBuilder();
            for (byte b2 : messageDigest.digest()) {
                sb.append(String.format("%02x", Byte.valueOf(b2)));
            }
            return sb.toString();
        } catch (Throwable unused) {
            return "?";
        }
    }

    private static byte[] sha1(byte[] bArr, int i) {
        try {
            MessageDigest messageDigest = MessageDigest.getInstance(MessageDigestAlgorithms.SHA_1);
            messageDigest.update(bArr, i, bArr.length - i);
            return messageDigest.digest();
        } catch (Throwable unused) {
            return new byte[20];
        }
    }

    private static byte[] read(File file) {
        try {
            FileInputStream fileInputStream = new FileInputStream(file);
            try {
                int length = (int) file.length();
                byte[] bArr = new byte[length];
                int i = 0;
                while (i < length) {
                    int i2 = fileInputStream.read(bArr, i, length - i);
                    if (i2 >= 0) {
                        i += i2;
                    }
                }
                return bArr;
            } finally {
                try {
                    fileInputStream.close();
                } catch (Throwable unused) {
                }
            }
        } catch (Throwable unused2) {
            return null;
        }
    }

    private static class Entry {
        int classes;
        String content;
        byte[] data;
        int empty;
        String family;
        File file;

        private Entry() {
            this.empty = Integer.MAX_VALUE;
        }
    }

    /* JADX WARN: Multi-variable type inference failed */
    /* JADX WARN: Removed duplicated region for block: B:109:0x02ee  */
    /* JADX WARN: Removed duplicated region for block: B:121:0x032b  */
    /* JADX WARN: Removed duplicated region for block: B:123:0x035f  */
    /* JADX WARN: Removed duplicated region for block: B:124:0x0362  */
    /* JADX WARN: Removed duplicated region for block: B:175:0x048b  */
    /* JADX WARN: Removed duplicated region for block: B:176:0x049b  */
    /* JADX WARN: Removed duplicated region for block: B:204:0x02e2 A[EXC_TOP_SPLITTER, SYNTHETIC] */
    /* JADX WARN: Type inference failed for: r13v10 */
    /* JADX WARN: Type inference failed for: r13v11, types: [cn.mhook.mhook.xposed.dump.DexConsolidator$Entry] */
    /* JADX WARN: Type inference failed for: r13v12, types: [java.lang.Object] */
    /* JADX WARN: Type inference failed for: r13v14, types: [cn.mhook.mhook.xposed.dump.DexConsolidator$Entry] */
    /* JADX WARN: Type inference failed for: r13v15 */
    /* JADX WARN: Type inference failed for: r13v16 */
    /* JADX WARN: Type inference failed for: r2v10 */
    /* JADX WARN: Type inference failed for: r2v8 */
    /* JADX WARN: Type inference failed for: r2v9, types: [java.io.FileOutputStream] */
    /*
        Code decompiled incorrectly, please refer to instructions dump.
        To view partially-correct add '--show-bad-code' argument
    */
    public static java.lang.String consolidate(java.io.File r23) {
        /*
            Method dump skipped, instructions count: 1193
            To view this dump add '--comments-level debug' option
        */
        throw new UnsupportedOperationException("Method not decompiled: cn.mhook.mhook.xposed.dump.DexConsolidator.consolidate(java.io.File):java.lang.String");
    }

    private static int removedBytes(List<File> list) {
        Iterator<File> it = list.iterator();
        int length = 0;
        while (it.hasNext()) {
            length = (int) (length + it.next().length());
        }
        return length;
    }

    private static byte[] repair(byte[] bArr) {
        int length = bArr.length;
        byte[] bArr2 = new byte[length];
        System.arraycopy(bArr, 0, bArr2, 0, bArr.length);
        putInt(bArr2, 32, length);
        putInt(bArr2, 36, 112);
        System.arraycopy(sha1(bArr2, 32), 0, bArr2, 12, 20);
        Adler32 adler32 = new Adler32();
        adler32.update(bArr2, 12, length - 12);
        putInt(bArr2, 8, (int) adler32.getValue());
        return bArr2;
    }

    private static String fmt(int i) {
        if (i < 1024) {
            return i + " B";
        }
        if (i < 1048576) {
            return String.format("%.1f KB", Double.valueOf(i / 1024.0d));
        }
        return String.format("%.2f MB", Double.valueOf((i / 1024.0d) / 1024.0d));
    }
}
