package cn.mhook.npatch;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import org.apache.commons.io.FilenameUtils;
import org.apache.commons.io.IOUtils;

/* loaded from: /tmp/out219/classes.dex */
public class DexScanner {
    public static List<String> findApplicationClasses(List<File> list) throws IOException {
        ArrayList arrayList = new ArrayList();
        Iterator<String[]> it = findApplicationHierarchy(list).iterator();
        while (it.hasNext()) {
            arrayList.add(it.next()[0]);
        }
        return arrayList;
    }

    public static boolean isHostOrFramework(String str) {
        if (str == null) {
            return true;
        }
        String lowerCase = str.toLowerCase();
        return lowerCase.startsWith("top.niunaijun.") || lowerCase.startsWith("cn.mhook.") || lowerCase.startsWith("com.saurik.") || lowerCase.startsWith("de.robv.") || lowerCase.startsWith("android.") || lowerCase.startsWith("androidx.") || lowerCase.startsWith("java.") || lowerCase.startsWith("javax.") || lowerCase.startsWith("kotlin.") || lowerCase.startsWith("kotlinx.") || lowerCase.startsWith("com.android.") || lowerCase.startsWith("dalvik.") || lowerCase.startsWith("libcore.") || lowerCase.startsWith("org.apache.");
    }

    public static boolean isShellProxyName(String str) {
        if (str != null && !str.isEmpty()) {
            String lowerCase = str.toLowerCase();
            if (!lowerCase.contains("wrapperproxy") && !lowerCase.contains("proxyapplication") && !lowerCase.contains("stubapp") && !lowerCase.contains("stub") && !lowerCase.contains("shell") && !lowerCase.contains("jiagu") && !lowerCase.contains("secneo") && !lowerCase.contains("secshell") && !lowerCase.contains("s.h.e.l.l") && !lowerCase.contains("bangcle") && !lowerCase.contains("ijiami") && !lowerCase.contains("legu") && !lowerCase.contains("netease") && !lowerCase.contains("nis.wrapper") && !lowerCase.contains("proxy")) {
                return false;
            }
        }
        return true;
    }

    public static String pickRealApplication(List<String[]> list, String str, String str2) {
        int i = 9999;
        String[] strArr = null;
        if (list == null || list.isEmpty()) {
            return null;
        }
        String lowerCase = str == null ? "" : toClassName(str).toLowerCase();
        ArrayList<String[]> arrayList = new ArrayList();
        for (String[] strArr2 : list) {
            String className = toClassName(strArr2[0]);
            String str3 = strArr2[1];
            String className2 = str3 == null ? "" : toClassName(str3);
            String lowerCase2 = className.toLowerCase();
            String lowerCase3 = className2.toLowerCase();
            if (!lowerCase2.equals(lowerCase) && !lowerCase3.equals(lowerCase) && !lowerCase2.contains("wrapperproxy") && !lowerCase2.contains("proxyapplication") && !lowerCase2.contains("stub") && !lowerCase2.contains("shell") && !isHostOrFramework(className)) {
                arrayList.add(strArr2);
            }
        }
        if (arrayList.isEmpty()) {
            return null;
        }
        HashSet hashSet = new HashSet();
        Iterator it = arrayList.iterator();
        while (it.hasNext()) {
            String str4 = ((String[]) it.next())[1];
            if (str4 != null) {
                hashSet.add(toClassName(str4));
            }
        }
        ArrayList<String[]> arrayList2 = new ArrayList();
        for (String[] strArr3 : arrayList) {
            if (!hashSet.contains(toClassName(strArr3[0]))) {
                arrayList2.add(strArr3);
            }
        }
        if (arrayList2.isEmpty()) {
            arrayList2 = arrayList;
        }
        int i2 = Integer.MIN_VALUE;
        for (String[] strArr4 : arrayList2) {
            String lowerCase4 = toClassName(strArr4[0]).toLowerCase();
            String str5 = strArr4[1];
            String className3 = str5 == null ? "" : toClassName(str5);
            if (strArr4.length > 2) {
                try {
                    i = Integer.parseInt(strArr4[2]);
                } catch (Throwable unused) {
                }
            } else {
                i = 9999;
            }
            int i3 = -(i == 9999 ? 500 : Math.min(i, 50) * 20);
            Iterator it2 = arrayList.iterator();
            while (true) {
                if (!it2.hasNext()) {
                    break;
                }
                if (toClassName(((String[]) it2.next())[0]).equals(className3)) {
                    i3 += 40;
                    break;
                }
            }
            if (lowerCase4.endsWith("application")) {
                i3 += 40;
            } else if (lowerCase4.endsWith("app")) {
                i3 += 10;
            }
            if (str2 != null && !str2.isEmpty() && lowerCase4.startsWith(str2.toLowerCase() + ".")) {
                i3 += 1000;
            }
            if (i3 > i2) {
                strArr = strArr4;
                i2 = i3;
            }
        }
        return toClassName(strArr[0]);
    }

    public static String pickRealApplication(List<String[]> list, String str) {
        return pickRealApplication(list, str, null);
    }

    private static String toClassName(String str) {
        if (str == null) {
            return null;
        }
        return (str.startsWith("L") && str.endsWith(";")) ? str.substring(1, str.length() - 1).replace(IOUtils.DIR_SEPARATOR_UNIX, FilenameUtils.EXTENSION_SEPARATOR) : str;
    }

    public static List<String[]> findApplicationHierarchy(List<File> list) throws IOException {
        HashMap<String, String> map = new HashMap<>();
        HashMap<String, Integer> map2 = new HashMap<>();
        Iterator<File> it = list.iterator();
        int i = 0;
        while (it.hasNext()) {
            byte[] file = readFile(it.next());
            if (file.length >= 112 && file[0] == 100 && file[1] == 101 && file[2] == 120 && file[3] == 10) {
                try {
                    int u32 = readU32(file, 56);
                    int u322 = readU32(file, 60);
                    int u323 = readU32(file, 64);
                    int u324 = readU32(file, 68);
                    int u325 = readU32(file, 96);
                    int u326 = readU32(file, 100);
                    for (int i2 = 0; i2 < u325; i2++) {
                        int i3 = (i2 * 32) + u326;
                        String strTypeString = typeString(file, readU32(file, i3), u32, u322, u323, u324);
                        String strTypeString2 = typeString(file, readU32(file, i3 + 8), u32, u322, u323, u324);
                        if (strTypeString != null) {
                            map.put(strTypeString, strTypeString2);
                            if (!map2.containsKey(strTypeString)) {
                                map2.put(strTypeString, Integer.valueOf(i));
                            }
                        }
                    }
                } catch (Throwable unused) {
                }
            }
            i++;
        }
        ArrayList arrayList = new ArrayList();
        for (Map.Entry entry : map.entrySet()) {
            if (reachesApplication((String) entry.getKey(), map)) {
                Integer num = (Integer) map2.get(entry.getKey());
                String[] strArr = new String[3];
                strArr[0] = (String) entry.getKey();
                strArr[1] = (String) entry.getValue();
                strArr[2] = String.valueOf(num == null ? 9999 : num.intValue());
                arrayList.add(strArr);
            }
        }
        return arrayList;
    }

    private static boolean reachesApplication(String str, Map<String, String> map) {
        int i = 0;
        while (str != null) {
            int i2 = i + 1;
            if (i >= 10) {
                break;
            }
            if ("Landroid/app/Application;".equals(str)) {
                return true;
            }
            str = map.get(str);
            i = i2;
        }
        return false;
    }

    private static String typeString(byte[] bArr, int i, int i2, int i3, int i4, int i5) {
        int u32;
        if (i >= i4 || (u32 = readU32(bArr, i5 + (i * 4))) >= i2) {
            return null;
        }
        int i6 = uleb(bArr, readU32(bArr, i3 + (u32 * 4)))[1];
        int i7 = i6;
        while (i7 < bArr.length && bArr[i7] != 0) {
            i7++;
        }
        return new String(bArr, i6, i7 - i6, StandardCharsets.UTF_8);
    }

    public static byte[] readFile(File file) throws IOException {
        FileInputStream fileInputStream = new FileInputStream(file);
        try {
            ByteArrayOutputStream byteArrayOutputStream = new ByteArrayOutputStream();
            byte[] bArr = new byte[65536];
            while (true) {
                int i = fileInputStream.read(bArr);
                if (i == -1) {
                    return byteArrayOutputStream.toByteArray();
                }
                byteArrayOutputStream.write(bArr, 0, i);
            }
        } finally {
            fileInputStream.close();
        }
    }

    private static int readU32(byte[] bArr, int i) {
        return ((bArr[i + 3] & 255) << 24) | (bArr[i] & 255) | ((bArr[i + 1] & 255) << 8) | ((bArr[i + 2] & 255) << 16);
    }

    private static int[] uleb(byte[] bArr, int i) {
        int i2 = 0;
        int i3 = 0;
        while (true) {
            int i4 = bArr[i];
            i++;
            i2 |= (i4 & 0x7f) << i3;
            if ((i4 & 128) == 0) {
                return new int[]{i2, i};
            }
            i3 += 7;
        }
    }
}
