package cn.mhook.mhook.xposed.dump;

import android.util.Log;
import cn.mhook.mhook.xposed.fix.ShareConstants;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Map;
import org.apache.commons.io.FilenameUtils;
import org.apache.commons.io.IOUtils;
import top.niunaijun.blackbox.core.system.JarConfig;

/* loaded from: /tmp/out219/classes.dex */
public class CodeItemBackfiller {
    private static final int HDR = 112;
    private static final String TAG = "CodeItemBackfiller";
    private static Field sArtMethodField;
    private static Method sGetInt;
    private static Method sGetLong;
    private static volatile long sMapsAt;
    private static volatile long[][] sReadable;
    private static Object sUnsafe;

    private static long fix(long j) {
        return j & 281474976710655L;
    }

    public static int backfillDir(File file, ClassLoader classLoader) {
        File[] fileArrListFiles;
        byte[] all;
        int iBackfill;
        if (file == null || classLoader == null || (fileArrListFiles = file.listFiles()) == null) {
            return 0;
        }
        int i = 0;
        for (File file2 : fileArrListFiles) {
            try {
                if (file2.isFile() && file2.getName().endsWith(ShareConstants.DEX_SUFFIX) && (all = readAll(file2)) != null && all.length >= 112 && isDex(all) && (iBackfill = backfill(all, classLoader)) > 0) {
                    writeAll(file2, all);
                    i += iBackfill;
                    Log.i(TAG, file2.getName() + " backfill insns=" + iBackfill);
                }
            } catch (Throwable unused) {
            }
        }
        return i;
    }

    private static boolean isDex(byte[] bArr) {
        return bArr != null && bArr.length > 8 && bArr[0] == 100 && bArr[1] == 101 && bArr[2] == 120 && bArr[3] == 10;
    }

    static int backfill(byte[] bArr, ClassLoader classLoader) {
        String strTypeDesc;
        if (bArr != null && bArr.length >= 112) {
            int iLe32 = le32(bArr, 60);
            int iLe322 = le32(bArr, 68);
            int iLe323 = le32(bArr, 92);
            int iLe324 = le32(bArr, 96);
            int iLe325 = le32(bArr, 100);
            if (iLe32 > 0 && iLe322 > 0 && iLe323 > 0 && iLe325 > 0) {
                HashMap map = new HashMap();
                int iBackfillMethod = 0;
                for (int i = 0; i < iLe324; i++) {
                    int i2 = (i * 32) + iLe325;
                    if (i2 + 32 > bArr.length) {
                        break;
                    }
                    int iLe326 = le32(bArr, i2);
                    int iLe327 = le32(bArr, i2 + 24);
                    if (iLe327 > 0 && (strTypeDesc = typeDesc(bArr, iLe326, iLe322, iLe32)) != null) {
                        try {
                            Class<?> cls = Class.forName(descName(strTypeDesc), false, classLoader);
                            map.clear();
                            collectRuntime(cls, map);
                            if (!map.isEmpty()) {
                                int[] iArr = {iLe327};
                                skipUleb(bArr, iArr);
                                skipUleb(bArr, iArr);
                                int iUleb = uleb(bArr, iArr);
                                int iUleb2 = 0;
                                for (int i3 = 0; i3 < iUleb; i3++) {
                                    iUleb2 += uleb(bArr, iArr);
                                    uleb(bArr, iArr);
                                    iBackfillMethod += backfillMethod(bArr, iUleb2, uleb(bArr, iArr), map);
                                }
                                int iUleb3 = uleb(bArr, iArr);
                                int iUleb4 = 0;
                                for (int i4 = 0; i4 < iUleb3; i4++) {
                                    iUleb4 += uleb(bArr, iArr);
                                    uleb(bArr, iArr);
                                    iBackfillMethod += backfillMethod(bArr, iUleb4, uleb(bArr, iArr), map);
                                }
                            }
                        } catch (Throwable unused) {
                        }
                    }
                }
                return iBackfillMethod;
            }
        }
        return 0;
    }

    private static int backfillMethod(byte[] bArr, int i, int i2, Map<Integer, Long> map) {
        int iLe32;
        if (i2 > 0) {
            int i5 = i2 + 16;
            try {
                if (i5 > bArr.length || (iLe32 = le32(bArr, i2 + 12)) <= 0) {
                    return 0;
                }
                int i3 = 0;
                while (i3 < iLe32) {
                    int i6 = (i3 * 2) + i5;
                    if (!(i6 + 2 <= bArr.length && bArr[i6] == 0 && bArr[i6 + 1] == 0)) {
                        break;
                    }
                    i3++;
                }
                if (i3 < iLe32) {
                    return 0;
                }
                Long l = map.get(Integer.valueOf(i));
                if (l != null && l.longValue() != 0) {
                    long jLongValue = l.longValue();
                    int i4 = isReadable(jLongValue, 16) ? readInt(12 + jLongValue) : 0;
                    if (i4 > 0 && i4 <= iLe32) {
                        long j = jLongValue + 16;
                        if (!isReadable(j, i4 * 2)) {
                            return 0;
                        }
                        for (int i7 = 0; i7 < i4; i7++) {
                            int i8 = i7 * 2;
                            int i9 = i5 + i8;
                            if (i9 + 2 > bArr.length) {
                                return 1;
                            }
                            int i10 = readInt(i8 + j);
                            bArr[i9] = (byte) (i10 & 255);
                            bArr[i9 + 1] = (byte) (((65535 & i10) >> 8) & 255);
                        }
                        return 1;
                    }
                }
            } catch (Throwable unused) {
            }
        }
        return 0;
    }

    private static void collectRuntime(Class<?> cls, Map<Integer, Long> map) {
        try {
            for (Method method : cls.getDeclaredMethods()) {
                put(map, method);
            }
        } catch (Throwable unused) {
        }
        try {
            for (Constructor<?> constructor : cls.getDeclaredConstructors()) {
                put(map, constructor);
            }
        } catch (Throwable unused2) {
        }
    }

    private static void put(Map<Integer, Long> map, Object obj) {
        try {
            if (sArtMethodField == null) {
                for (Class<?> superclass = obj.getClass(); superclass != null && sArtMethodField == null; superclass = superclass.getSuperclass()) {
                    try {
                        Field declaredField = superclass.getDeclaredField("artMethod");
                        if (declaredField.getType() == Long.TYPE) {
                            sArtMethodField = declaredField;
                        }
                    } catch (Throwable unused) {
                    }
                }
                Field field = sArtMethodField;
                if (field == null) {
                    return;
                } else {
                    field.setAccessible(true);
                }
            }
            long jFix = fix(sArtMethodField.getLong(obj));
            if (jFix != 0 && isReadable(jFix, 24)) {
                int i = readInt(8 + jFix);
                long ptr = readPtr(jFix + 16);
                if (i >= 0 && ptr != 0) {
                    map.put(Integer.valueOf(i), Long.valueOf(ptr));
                }
            }
        } catch (Throwable unused2) {
        }
    }

    private static String typeDesc(byte[] bArr, int i, int i2, int i3) {
        int i4 = i2 + (i * 4);
        try {
            if (i4 + 4 > bArr.length) {
                return null;
            }
            int iLe32 = i3 + (le32(bArr, i4) * 4);
            if (iLe32 + 4 > bArr.length) {
                return null;
            }
            int iLe322 = le32(bArr, iLe32);
            uleb(bArr, new int[]{iLe322});
            int[] iArr = {iLe322};
            String str = new String(bArr, iArr[0], uleb(bArr, iArr), "UTF-8");
            while (str.endsWith("\u0000")) {
                str = str.substring(0, str.length() - 1);
            }
            return str;
        } catch (Throwable unused) {
            return null;
        }
    }

    private static String descName(String str) {
        return (str == null || str.length() < 3 || !str.startsWith("L") || !str.endsWith(";")) ? str : str.substring(1, str.length() - 1).replace(IOUtils.DIR_SEPARATOR_UNIX, FilenameUtils.EXTENSION_SEPARATOR);
    }

    private static int le32(byte[] bArr, int i) {
        return ((bArr[i + 3] & 255) << 24) | (bArr[i] & 255) | ((bArr[i + 1] & 255) << 8) | ((bArr[i + 2] & 255) << 16);
    }

    private static int uleb(byte[] bArr, int[] iArr) {
        int i = iArr[0];
        int i2 = 0;
        int i3 = 0;
        while (true) {
            if (i >= bArr.length) {
                break;
            }
            int i4 = i + 1;
            byte b2 = bArr[i];
            i2 |= (b2 & 127) << i3;
            i3 += 7;
            if ((b2 & 128) == 0) {
                i = i4;
                break;
            }
            i = i4;
        }
        iArr[0] = i;
        return i2;
    }

    private static void skipUleb(byte[] bArr, int[] iArr) {
        uleb(bArr, iArr);
    }

    private static byte[] readAll(File file) {
        try {
            FileInputStream fileInputStream = new FileInputStream(file);
            try {
                ByteArrayOutputStream byteArrayOutputStream = new ByteArrayOutputStream();
                byte[] bArr = new byte[65536];
                while (true) {
                    int i = fileInputStream.read(bArr);
                    if (i == -1) {
                        byte[] byteArray = byteArrayOutputStream.toByteArray();
                        fileInputStream.close();
                        return byteArray;
                    }
                    byteArrayOutputStream.write(bArr, 0, i);
                }
            } finally {
            }
        } catch (Throwable unused) {
            return null;
        }
    }

    private static void writeAll(File file, byte[] bArr) {
        try {
            FileOutputStream fileOutputStream = new FileOutputStream(file);
            try {
                fileOutputStream.write(bArr);
                fileOutputStream.close();
            } finally {
            }
        } catch (Throwable unused) {
        }
    }

    private static boolean initUnsafe() {
        if (sUnsafe != null) {
            return true;
        }
        try {
            Class<?> cls = Class.forName("sun.misc.Unsafe");
            Field declaredField = cls.getDeclaredField("theUnsafe");
            declaredField.setAccessible(true);
            sUnsafe = declaredField.get(null);
            sGetInt = cls.getMethod("getInt", Long.TYPE);
            sGetLong = cls.getMethod("getLong", Long.TYPE);
            return true;
        } catch (Throwable unused) {
            return false;
        }
    }

    private static int readInt(long j) {
        try {
            if (initUnsafe()) {
                return ((Integer) sGetInt.invoke(sUnsafe, Long.valueOf(fix(j)))).intValue();
            }
            return 0;
        } catch (Throwable unused) {
            return 0;
        }
    }

    private static long readPtr(long j) {
        try {
            if (initUnsafe()) {
                return fix(((Long) sGetLong.invoke(sUnsafe, Long.valueOf(fix(j)))).longValue());
            }
            return 0L;
        } catch (Throwable unused) {
            return 0L;
        }
    }

    private static void loadMaps() {
        String strSubstring;
        int iIndexOf;
        ArrayList arrayList = new ArrayList();
        BufferedReader bufferedReader = null;
        try {
            try {
                BufferedReader bufferedReader2 = new BufferedReader(new FileReader("/proc/self/maps"), 32768);
                while (true) {
                    try {
                        String line = bufferedReader2.readLine();
                        if (line == null) {
                            break;
                        }
                        int iIndexOf2 = line.indexOf(32);
                        if (iIndexOf2 > 0 && (iIndexOf = (strSubstring = line.substring(0, iIndexOf2)).indexOf(45)) > 0) {
                            int i = iIndexOf2 + 1;
                            String strSubstring2 = line.length() > i ? line.substring(i, Math.min(iIndexOf2 + 5, line.length())) : "";
                            if (!strSubstring2.isEmpty() && strSubstring2.charAt(0) == 'r') {
                                try {
                                    arrayList.add(new long[]{Long.parseLong(strSubstring.substring(0, iIndexOf), 16), Long.parseLong(strSubstring.substring(iIndexOf + 1), 16)});
                                } catch (Throwable unused) {
                                }
                            }
                        }
                    } catch (Throwable unused2) {
                        bufferedReader = bufferedReader2;
                        if (bufferedReader != null) {
                            bufferedReader.close();
                        }
                        sReadable = (long[][]) arrayList.toArray(new long[0][]);
                        sMapsAt = System.currentTimeMillis();
                    }
                }
                bufferedReader2.close();
            } catch (Throwable unused3) {
            }
        } catch (Throwable unused4) {
        }
        sReadable = (long[][]) arrayList.toArray(new long[0][]);
        sMapsAt = System.currentTimeMillis();
    }

    private static boolean isReadable(long j, int i) {
        if (j > 0 && i >= 0) {
            long[][] jArr = sReadable;
            if (jArr == null || System.currentTimeMillis() - sMapsAt > JarConfig.MAX_RETRY_DELAY_MS) {
                loadMaps();
                jArr = sReadable;
            }
            if (jArr == null) {
                return false;
            }
            long j2 = i + j;
            for (long[] jArr2 : jArr) {
                if (j >= jArr2[0] && j2 <= jArr2[1]) {
                    return true;
                }
            }
        }
        return false;
    }
}
