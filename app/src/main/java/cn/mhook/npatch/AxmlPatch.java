package cn.mhook.npatch;

import com.reandroid.arsc.value.ResTableEntry;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import net.dongliu.apk.parser.struct.ChunkType;

/* loaded from: /tmp/out219/classes.dex */
public class AxmlPatch {

    public static final class ManifestInfo {
        public String launcherActivity;
        public String packageName;
        public final List<String> activities = new ArrayList();
        public final Set<String> parents = new HashSet();
    }

    public static byte[] replaceString(byte[] bArr, String str, String str2) throws IOException {
        int i;
        int u32;
        int i2;
        int[] iArr;
        int i3 = 8;
        if (bArr.length >= 8) {
            while (true) {
                i = 1;
                if (i3 + 8 > bArr.length) {
                    i3 = -1;
                    u32 = 0;
                    break;
                }
                int u16 = readU16(bArr, i3);
                u32 = readU32(bArr, i3 + 4);
                if (u16 == 1) {
                    break;
                }
                i3 += u32;
            }
            if (i3 >= 0) {
                int u322 = readU32(bArr, i3 + 8);
                int u323 = readU32(bArr, i3 + 12);
                int u324 = readU32(bArr, i3 + 16);
                int u325 = readU32(bArr, i3 + 20);
                int u326 = readU32(bArr, i3 + 24);
                int u162 = readU16(bArr, i3 + 2);
                boolean z = (u324 & 256) != 0;
                String[] strArr = new String[u322];
                int i4 = 0;
                while (i4 < u322) {
                    int i5 = i;
                    int u327 = i3 + u325 + readU32(bArr, i3 + 28 + (i4 * 4));
                    if (z) {
                        int i6 = uleb(bArr, uleb(bArr, u327)[i5])[i5];
                        int i7 = i6;
                        while (bArr[i7] != 0) {
                            i7++;
                        }
                        strArr[i4] = new String(bArr, i6, i7 - i6, "UTF-8");
                    } else {
                        strArr[i4] = new String(bArr, u327 + 2, readU16(bArr, u327) * 2, "UTF-16LE");
                    }
                    i4++;
                    i = i5;
                }
                int i8 = i;
                int i9 = 0;
                while (true) {
                    if (i9 >= u322) {
                        i2 = -1;
                        break;
                    }
                    if (str.equals(strArr[i9])) {
                        i2 = i9;
                        break;
                    }
                    i9++;
                }
                if (i2 >= 0) {
                    strArr[i2] = str2;
                    int[] iArr2 = new int[u322];
                    ByteArrayOutputStream byteArrayOutputStream = new ByteArrayOutputStream();
                    int i10 = 0;
                    while (i10 < u322) {
                        iArr2[i10] = byteArrayOutputStream.size();
                        int i11 = u32;
                        String str3 = strArr[i10];
                        if (z) {
                            iArr = iArr2;
                            byte[] bytes = str3.getBytes("UTF-8");
                            writeUleb(byteArrayOutputStream, str3.length());
                            writeUleb(byteArrayOutputStream, bytes.length);
                            byteArrayOutputStream.write(bytes);
                            byteArrayOutputStream.write(0);
                        } else {
                            iArr = iArr2;
                            byte[] bytes2 = str3.getBytes("UTF-16LE");
                            writeU16(byteArrayOutputStream, bytes2.length / 2);
                            byteArrayOutputStream.write(bytes2);
                            byteArrayOutputStream.write(0);
                            byteArrayOutputStream.write(0);
                        }
                        i10++;
                        u32 = i11;
                        iArr2 = iArr;
                    }
                    int i12 = u32;
                    int[] iArr3 = iArr2;
                    if (u323 > 0) {
                        byteArrayOutputStream.write(Arrays.copyOfRange(bArr, i3 + u326, i3 + i12));
                    }
                    ByteArrayOutputStream byteArrayOutputStream2 = new ByteArrayOutputStream();
                    for (int i13 = 0; i13 < u322; i13++) {
                        writeU32(byteArrayOutputStream2, iArr3[i13]);
                    }
                    ByteArrayOutputStream byteArrayOutputStream3 = new ByteArrayOutputStream();
                    byteArrayOutputStream3.write(byteArrayOutputStream2.toByteArray());
                    byteArrayOutputStream3.write(byteArrayOutputStream.toByteArray());
                    int size = byteArrayOutputStream3.size() + u162;
                    while (size % 4 != 0) {
                        byteArrayOutputStream3.write(0);
                        size++;
                    }
                    ByteArrayOutputStream byteArrayOutputStream4 = new ByteArrayOutputStream();
                    writeU16(byteArrayOutputStream4, i8);
                    writeU16(byteArrayOutputStream4, u162);
                    writeU32(byteArrayOutputStream4, size);
                    writeU32(byteArrayOutputStream4, u322);
                    writeU32(byteArrayOutputStream4, u323);
                    writeU32(byteArrayOutputStream4, u324);
                    writeU32(byteArrayOutputStream4, u325);
                    writeU32(byteArrayOutputStream4, u326);
                    byteArrayOutputStream4.write(byteArrayOutputStream3.toByteArray());
                    ByteArrayOutputStream byteArrayOutputStream5 = new ByteArrayOutputStream();
                    byteArrayOutputStream5.write(bArr, 0, i3);
                    byteArrayOutputStream5.write(byteArrayOutputStream4.toByteArray());
                    int i14 = i3 + i12;
                    byteArrayOutputStream5.write(bArr, i14, bArr.length - i14);
                    byte[] byteArray = byteArrayOutputStream5.toByteArray();
                    writeU32(byteArray, 4, byteArray.length);
                    return byteArray;
                }
            }
        }
        return bArr;
    }

    public static String findApplicationName(byte[] bArr) throws IOException {
        int i;
        int u32;
        if (bArr.length < 8) {
            return null;
        }
        int i2 = 8;
        while (true) {
            if (i2 + 8 > bArr.length) {
                i2 = -1;
                u32 = 0;
                break;
            }
            int u16 = readU16(bArr, i2);
            u32 = readU32(bArr, i2 + 4);
            if (u16 == 1) {
                break;
            }
            i2 += u32;
        }
        if (i2 < 0) {
            return null;
        }
        int u322 = readU32(bArr, i2 + 8);
        int u323 = readU32(bArr, i2 + 16);
        int u324 = readU32(bArr, i2 + 20);
        boolean z = (u323 & 256) != 0;
        String[] strArr = new String[u322];
        for (int i3 = 0; i3 < u322; i3++) {
            int u325 = i2 + u324 + readU32(bArr, i2 + 28 + (i3 * 4));
            if (z) {
                int i4 = uleb(bArr, uleb(bArr, u325)[1])[1];
                int i5 = i4;
                while (bArr[i5] != 0) {
                    i5++;
                }
                strArr[i3] = new String(bArr, i4, i5 - i4, "UTF-8");
            } else {
                strArr[i3] = new String(bArr, u325 + 2, readU16(bArr, u325) * 2, "UTF-16LE");
            }
        }
        int i6 = i2 + u32;
        while (i6 + 8 <= bArr.length) {
            int u162 = readU16(bArr, i6);
            int u326 = readU32(bArr, i6 + 4);
            if (u162 == 258) {
                int u327 = readU32(bArr, i6 + 20);
                if ("application".equals((u327 < 0 || u327 >= u322) ? null : strArr[u327])) {
                    int u163 = readU16(bArr, i6 + 24);
                    int u164 = readU16(bArr, i6 + 28);
                    int i7 = i6 + 16 + u163;
                    for (i = 0; i < u164; i++) {
                        int i8 = (i * 20) + i7;
                        int u328 = readU32(bArr, i8 + 4);
                        int u329 = readU32(bArr, i8 + 8);
                        if ("name".equals((u328 < 0 || u328 >= u322) ? null : strArr[u328]) && u329 >= 0 && u329 < u322) {
                            return strArr[u329];
                        }
                    }
                    return null;
                }
            }
            i6 += u326;
        }
        return null;
    }

    public static String findPackageName(byte[] bArr) throws IOException {
        int i;
        int u32;
        if (bArr.length < 8) {
            return null;
        }
        int i2 = 8;
        while (true) {
            if (i2 + 8 > bArr.length) {
                i2 = -1;
                u32 = 0;
                break;
            }
            int u16 = readU16(bArr, i2);
            u32 = readU32(bArr, i2 + 4);
            if (u16 == 1) {
                break;
            }
            i2 += u32;
        }
        if (i2 < 0) {
            return null;
        }
        int u322 = readU32(bArr, i2 + 8);
        int u323 = readU32(bArr, i2 + 16);
        int u324 = readU32(bArr, i2 + 20);
        boolean z = (u323 & 256) != 0;
        String[] strArr = new String[u322];
        for (int i3 = 0; i3 < u322; i3++) {
            int u325 = i2 + u324 + readU32(bArr, i2 + 28 + (i3 * 4));
            if (z) {
                int i4 = uleb(bArr, uleb(bArr, u325)[1])[1];
                int i5 = i4;
                while (bArr[i5] != 0) {
                    i5++;
                }
                strArr[i3] = new String(bArr, i4, i5 - i4, "UTF-8");
            } else {
                strArr[i3] = new String(bArr, u325 + 2, readU16(bArr, u325) * 2, "UTF-16LE");
            }
        }
        int i6 = i2 + u32;
        while (i6 + 8 <= bArr.length) {
            int u162 = readU16(bArr, i6);
            int u326 = readU32(bArr, i6 + 4);
            if (u162 == 258) {
                int u163 = readU16(bArr, i6 + 24);
                int u164 = readU16(bArr, i6 + 28);
                int i7 = i6 + 16 + u163;
                for (i = 0; i < u164; i++) {
                    int i8 = (i * 20) + i7;
                    int u327 = readU32(bArr, i8 + 4);
                    int u328 = readU32(bArr, i8 + 8);
                    if ("package".equals((u327 < 0 || u327 >= u322) ? null : strArr[u327]) && u328 >= 0 && u328 < u322) {
                        return strArr[u328];
                    }
                }
                return null;
            }
            i6 += u326;
        }
        return null;
    }

    /* JADX WARN: Code restructure failed: missing block: B:100:0x0182, code lost:
    
        if (r10 == false) goto L115;
     */
    /* JADX WARN: Code restructure failed: missing block: B:101:0x0184, code lost:
    
        if (r16 == null) goto L103;
     */
    /* JADX WARN: Code restructure failed: missing block: B:102:0x0186, code lost:
    
        r8 = r16;
     */
    /* JADX WARN: Code restructure failed: missing block: B:103:0x0189, code lost:
    
        r8 = r12;
     */
    /* JADX WARN: Code restructure failed: missing block: B:104:0x018a, code lost:
    
        r4 = qualify(r1.packageName, r8);
     */
    /* JADX WARN: Code restructure failed: missing block: B:105:0x0190, code lost:
    
        if (r4 == null) goto L109;
     */
    /* JADX WARN: Code restructure failed: missing block: B:107:0x0198, code lost:
    
        if (r1.activities.contains(r4) != false) goto L109;
     */
    /* JADX WARN: Code restructure failed: missing block: B:108:0x019a, code lost:
    
        r1.activities.add(r4);
     */
    /* JADX WARN: Code restructure failed: missing block: B:109:0x019f, code lost:
    
        if (r13 == false) goto L114;
     */
    /* JADX WARN: Code restructure failed: missing block: B:110:0x01a1, code lost:
    
        if (r14 == false) goto L114;
     */
    /* JADX WARN: Code restructure failed: missing block: B:112:0x01a7, code lost:
    
        if (inp(r4) == false) goto L114;
     */
    /* JADX WARN: Code restructure failed: missing block: B:113:0x01a9, code lost:
    
        r1.launcherActivity = r4;
     */
    /* JADX WARN: Code restructure failed: missing block: B:114:0x01ab, code lost:
    
        r8 = null;
        r10 = false;
        r12 = null;
     */
    /* JADX WARN: Code restructure failed: missing block: B:115:0x01af, code lost:
    
        r8 = r16;
     */
    /* JADX WARN: Code restructure failed: missing block: B:116:0x01b1, code lost:
    
        r3 = r3 + r15;
     */
    /* JADX WARN: Code restructure failed: missing block: B:16:0x002b, code lost:
    
        if (r3 >= 0) goto L18;
     */
    /* JADX WARN: Code restructure failed: missing block: B:18:0x002f, code lost:
    
        r2 = readU32(r17, r3 + 8);
        r7 = readU32(r17, r3 + 16);
        r8 = readU32(r17, r3 + 20);
     */
    /* JADX WARN: Code restructure failed: missing block: B:19:0x0043, code lost:
    
        if ((r7 & 256) == 0) goto L21;
     */
    /* JADX WARN: Code restructure failed: missing block: B:20:0x0045, code lost:
    
        r7 = true;
     */
    /* JADX WARN: Code restructure failed: missing block: B:21:0x0047, code lost:
    
        r7 = false;
     */
    /* JADX WARN: Code restructure failed: missing block: B:22:0x0048, code lost:
    
        r9 = new java.lang.String[r2];
        r10 = 0;
     */
    /* JADX WARN: Code restructure failed: missing block: B:24:0x004d, code lost:
    
        if (r10 >= r2) goto L123;
     */
    /* JADX WARN: Code restructure failed: missing block: B:25:0x004f, code lost:
    
        r13 = (r3 + r8) + readU32(r17, (r3 + 28) + (r10 * 4));
     */
    /* JADX WARN: Code restructure failed: missing block: B:26:0x005b, code lost:
    
        if (r7 == false) goto L34;
     */
    /* JADX WARN: Code restructure failed: missing block: B:27:0x005d, code lost:
    
        r12 = uleb(r17, uleb(r17, r13)[1])[1];
        r13 = r12;
     */
    /* JADX WARN: Code restructure failed: missing block: B:29:0x006b, code lost:
    
        if (r13 >= r17.length) goto L127;
     */
    /* JADX WARN: Code restructure failed: missing block: B:31:0x006f, code lost:
    
        if (r17[r13] == 0) goto L128;
     */
    /* JADX WARN: Code restructure failed: missing block: B:32:0x0071, code lost:
    
        r13 = r13 + 1;
     */
    /* JADX WARN: Code restructure failed: missing block: B:33:0x0074, code lost:
    
        r9[r10] = new java.lang.String(r17, r12, r13 - r12, "UTF-8");
     */
    /* JADX WARN: Code restructure failed: missing block: B:34:0x007f, code lost:
    
        r12 = readU16(r17, r13);
        r13 = r13 + 2;
        r9[r10] = new java.lang.String(r17, r13, java.lang.Math.min(r12 * 2, r17.length - r13), "UTF-16LE");
     */
    /* JADX WARN: Code restructure failed: missing block: B:36:0x0097, code lost:
    
        r9[r10] = "";
     */
    /* JADX WARN: Code restructure failed: missing block: B:38:0x009c, code lost:
    
        r7 = new java.util.ArrayDeque();
        r3 = r3 + r4;
        r8 = null;
        r10 = false;
        r12 = null;
        r13 = false;
        r14 = false;
     */
    /* JADX WARN: Code restructure failed: missing block: B:40:0x00aa, code lost:
    
        if ((r3 + 8) > r17.length) goto L129;
     */
    /* JADX WARN: Code restructure failed: missing block: B:41:0x00ac, code lost:
    
        r4 = readU16(r17, r3);
        r15 = readU32(r17, r3 + 4);
     */
    /* JADX WARN: Code restructure failed: missing block: B:42:0x00b6, code lost:
    
        if (r15 > 0) goto L44;
     */
    /* JADX WARN: Code restructure failed: missing block: B:44:0x00ba, code lost:
    
        r16 = r8;
     */
    /* JADX WARN: Code restructure failed: missing block: B:45:0x00c2, code lost:
    
        if (r4 != 258) goto L90;
     */
    /* JADX WARN: Code restructure failed: missing block: B:46:0x00c4, code lost:
    
        r4 = readU32(r17, r3 + 20);
     */
    /* JADX WARN: Code restructure failed: missing block: B:47:0x00ca, code lost:
    
        if (r4 < 0) goto L50;
     */
    /* JADX WARN: Code restructure failed: missing block: B:48:0x00cc, code lost:
    
        if (r4 >= r2) goto L50;
     */
    /* JADX WARN: Code restructure failed: missing block: B:49:0x00ce, code lost:
    
        r4 = r9[r4];
     */
    /* JADX WARN: Code restructure failed: missing block: B:50:0x00d1, code lost:
    
        r4 = null;
     */
    /* JADX WARN: Code restructure failed: missing block: B:51:0x00d2, code lost:
    
        if (r4 != null) goto L53;
     */
    /* JADX WARN: Code restructure failed: missing block: B:52:0x00d4, code lost:
    
        r5 = "";
     */
    /* JADX WARN: Code restructure failed: missing block: B:53:0x00d6, code lost:
    
        r5 = r4;
     */
    /* JADX WARN: Code restructure failed: missing block: B:54:0x00d7, code lost:
    
        r7.push(r5);
     */
    /* JADX WARN: Code restructure failed: missing block: B:55:0x00e0, code lost:
    
        if ("manifest".equals(r4) == false) goto L61;
     */
    /* JADX WARN: Code restructure failed: missing block: B:57:0x00e4, code lost:
    
        if (r1.packageName != null) goto L61;
     */
    /* JADX WARN: Code restructure failed: missing block: B:58:0x00e6, code lost:
    
        r4 = attrString(r17, r3, r9, r2, "package");
     */
    /* JADX WARN: Code restructure failed: missing block: B:59:0x00ec, code lost:
    
        if (r4 == null) goto L115;
     */
    /* JADX WARN: Code restructure failed: missing block: B:60:0x00ee, code lost:
    
        r1.packageName = r4;
     */
    /* JADX WARN: Code restructure failed: missing block: B:62:0x00f8, code lost:
    
        if ("application".equals(r4) == false) goto L64;
     */
    /* JADX WARN: Code restructure failed: missing block: B:65:0x0102, code lost:
    
        if ("activity".equals(r4) != false) goto L80;
     */
    /* JADX WARN: Code restructure failed: missing block: B:67:0x0108, code lost:
    
        if ("activity-alias".equals(r4) == false) goto L69;
     */
    /* JADX WARN: Code restructure failed: missing block: B:69:0x010b, code lost:
    
        if (r10 == false) goto L115;
     */
    /* JADX WARN: Code restructure failed: missing block: B:71:0x0113, code lost:
    
        if ("action".equals(r4) != false) goto L74;
     */
    /* JADX WARN: Code restructure failed: missing block: B:73:0x011b, code lost:
    
        if ("category".equals(r4) == false) goto L115;
     */
    /* JADX WARN: Code restructure failed: missing block: B:74:0x011d, code lost:
    
        r4 = attrString(r17, r3, r9, r2, "name");
     */
    /* JADX WARN: Code restructure failed: missing block: B:75:0x0127, code lost:
    
        if ("android.intent.action.MAIN".equals(r4) == false) goto L77;
     */
    /* JADX WARN: Code restructure failed: missing block: B:76:0x0129, code lost:
    
        r13 = true;
     */
    /* JADX WARN: Code restructure failed: missing block: B:78:0x0130, code lost:
    
        if ("android.intent.category.LAUNCHER".equals(r4) == false) goto L115;
     */
    /* JADX WARN: Code restructure failed: missing block: B:79:0x0132, code lost:
    
        r8 = r16;
        r14 = true;
     */
    /* JADX WARN: Code restructure failed: missing block: B:80:0x0137, code lost:
    
        r5 = attrString(r17, r3, r9, r2, "name");
        r6 = attrString(r17, r3, r9, r2, "parentActivityName");
     */
    /* JADX WARN: Code restructure failed: missing block: B:81:0x0141, code lost:
    
        if (r6 == null) goto L85;
     */
    /* JADX WARN: Code restructure failed: missing block: B:82:0x0143, code lost:
    
        r6 = qualify(r1.packageName, r6);
     */
    /* JADX WARN: Code restructure failed: missing block: B:83:0x0149, code lost:
    
        if (r6 == null) goto L85;
     */
    /* JADX WARN: Code restructure failed: missing block: B:84:0x014b, code lost:
    
        r1.parents.add(r6);
     */
    /* JADX WARN: Code restructure failed: missing block: B:86:0x0154, code lost:
    
        if ("activity-alias".equals(r4) == false) goto L88;
     */
    /* JADX WARN: Code restructure failed: missing block: B:87:0x0156, code lost:
    
        r4 = attrString(r17, r3, r9, r2, "targetActivity");
     */
    /* JADX WARN: Code restructure failed: missing block: B:88:0x015d, code lost:
    
        r4 = null;
     */
    /* JADX WARN: Code restructure failed: missing block: B:89:0x015e, code lost:
    
        r8 = r4;
        r12 = r5;
        r10 = true;
        r13 = false;
        r14 = false;
     */
    /* JADX WARN: Code restructure failed: missing block: B:91:0x0166, code lost:
    
        if (r4 != 259) goto L115;
     */
    /* JADX WARN: Code restructure failed: missing block: B:93:0x016c, code lost:
    
        if (r7.isEmpty() == false) goto L95;
     */
    /* JADX WARN: Code restructure failed: missing block: B:94:0x016e, code lost:
    
        r4 = "";
     */
    /* JADX WARN: Code restructure failed: missing block: B:95:0x0170, code lost:
    
        r4 = (java.lang.String) r7.pop();
     */
    /* JADX WARN: Code restructure failed: missing block: B:97:0x017a, code lost:
    
        if ("activity".equals(r4) != false) goto L100;
     */
    /* JADX WARN: Code restructure failed: missing block: B:99:0x0180, code lost:
    
        if ("activity-alias".equals(r4) == false) goto L115;
     */
    /*
        Code decompiled incorrectly, please refer to instructions dump.
        To view partially-correct add '--show-bad-code' argument
    */
    public static cn.mhook.npatch.AxmlPatch.ManifestInfo readManifestInfo(byte[] r17) throws java.io.IOException {
        /*
            Method dump skipped, instructions count: 438
            To view this dump add '--comments-level debug' option
        */
        throw new UnsupportedOperationException("Method not decompiled: cn.mhook.npatch.AxmlPatch.readManifestInfo(byte[]):cn.mhook.npatch.AxmlPatch$ManifestInfo");
    }

    private static boolean inp(String str) {
        return (str == null || str.isEmpty()) ? false : true;
    }

    private static String qualify(String str, String str2) {
        if (str2 == null || str2.isEmpty()) {
            return null;
        }
        return str2.startsWith(".") ? str == null ? str2.substring(1) : str + str2 : (str2.indexOf(46) >= 0 || str == null) ? str2 : str + "." + str2;
    }

    private static String attrString(byte[] bArr, int i, String[] strArr, int i2, String str) {
        int u16 = readU16(bArr, i + 24);
        int u162 = readU16(bArr, i + 28);
        int i3 = i + 16 + u16;
        int i4 = 0;
        while (true) {
            if (i4 >= u162) {
                break;
            }
            int i5 = (i4 * 20) + i3;
            if (i5 + 20 > bArr.length) {
                break;
            }
            int u32 = readU32(bArr, i5 + 4);
            if (str.equals((u32 < 0 || u32 >= i2) ? null : strArr[u32])) {
                int u322 = readU32(bArr, i5 + 8);
                if (u322 >= 0 && u322 < i2) {
                    return strArr[u322];
                }
                int i6 = bArr[i5 + 15] & 255;
                int u323 = readU32(bArr, i5 + 16);
                if (i6 == 3 && u323 >= 0 && u323 < i2) {
                    return strArr[u323];
                }
            } else {
                i4++;
            }
        }
        return null;
    }

    public static byte[] setAttribute(byte[] bArr, String str, String str2, int i, int i2, String str3) throws IOException {
        int u32;
        int i3;
        byte[] bArrCopyOfRange;
        int iIndexOf;
        if (bArr.length >= 8) {
            int i4 = 8;
            while (true) {
                if (i4 + 8 > bArr.length) {
                    i4 = -1;
                    u32 = 0;
                    break;
                }
                int u16 = readU16(bArr, i4);
                u32 = readU32(bArr, i4 + 4);
                if (u16 == 1) {
                    break;
                }
                i4 += u32;
            }
            if (i4 >= 0) {
                int i5 = i4 + 8;
                int u322 = readU32(bArr, i5);
                int i6 = i4 + 12;
                int u323 = readU32(bArr, i6);
                int i7 = i4 + 16;
                int u324 = readU32(bArr, i7);
                int i8 = i4 + 20;
                int u325 = readU32(bArr, i8);
                int i9 = i4 + 24;
                int u326 = readU32(bArr, i9);
                boolean z = (u324 & 256) != 0;
                String[] strings = readStrings(bArr, i4, u322, u325, z);
                if (u323 > 0) {
                    int i10 = i4 + u326;
                    i3 = u32;
                    bArrCopyOfRange = Arrays.copyOfRange(bArr, i10, i4 + i3);
                } else {
                    i3 = u32;
                    bArrCopyOfRange = null;
                }
                if (indexOf(strings, "http://schemas.android.com/apk/res/android") < 0) {
                    String[] strArr = (String[]) Arrays.copyOf(strings, strings.length + 1);
                    strArr[strings.length] = "http://schemas.android.com/apk/res/android";
                    int length = strArr.length;
                    strings = strArr;
                }
                int iIndexOf2 = indexOf(strings, str2);
                if (iIndexOf2 < 0) {
                    String[] strArr2 = (String[]) Arrays.copyOf(strings, strings.length + 1);
                    strArr2[strings.length] = str2;
                    strings = strArr2;
                    iIndexOf2 = strArr2.length - 1;
                }
                if (str3 != null) {
                    iIndexOf = indexOf(strings, str3);
                    if (iIndexOf < 0) {
                        String[] strArr3 = (String[]) Arrays.copyOf(strings, strings.length + 1);
                        strArr3[strings.length] = str3;
                        strings = strArr3;
                        iIndexOf = strArr3.length - 1;
                    }
                } else {
                    iIndexOf = -1;
                }
                int i11 = u323 * 4;
                int length2 = (strings.length * 4) + i11 + 28;
                byte[] bArrBuildPool = buildPool(strings, bArrCopyOfRange, z, u323);
                int length3 = bArrBuildPool.length + 28;
                int length4 = bArr.length + (bArrBuildPool.length - (i3 - 28));
                int i12 = iIndexOf;
                byte[] bArr2 = new byte[length4];
                System.arraycopy(bArr, 0, bArr2, 0, i4);
                writeU16(bArr2, i4, 1);
                int i13 = i4;
                writeU16(bArr2, i4 + 2, 28);
                writeU32(bArr2, i13 + 4, length3);
                writeU32(bArr2, i5, strings.length);
                writeU32(bArr2, i6, u323);
                writeU32(bArr2, i7, u324);
                writeU32(bArr2, i8, length2);
                writeU32(bArr2, i9, length2 + (bArrBuildPool.length - i11));
                System.arraycopy(bArrBuildPool, 0, bArr2, i13 + 28, bArrBuildPool.length);
                int i14 = i13 + i3;
                System.arraycopy(bArr, i14, bArr2, ((i13 + length3) - i14) + i14, bArr.length - i14);
                int iFindElement = findElement(bArr2, str);
                if (iFindElement >= 0) {
                    int i15 = iFindElement + 28;
                    int u162 = readU16(bArr2, i15);
                    int u163 = iFindElement + 16 + readU16(bArr2, iFindElement + 24) + (u162 * 20);
                    byte[] bArr3 = new byte[20];
                    writeU32(bArr3, 0, -1);
                    writeU32(bArr3, 4, iIndexOf2);
                    int i16 = i12;
                    writeU32(bArr3, 8, i16);
                    bArr3[12] = 8;
                    bArr3[13] = 0;
                    bArr3[14] = 0;
                    bArr3[15] = (byte) i;
                    if (i != 3 || i16 < 0) {
                        i16 = i2;
                    }
                    writeU32(bArr3, 16, i16);
                    int i17 = length4 + 20;
                    byte[] bArr4 = new byte[i17];
                    System.arraycopy(bArr2, 0, bArr4, 0, u163);
                    System.arraycopy(bArr3, 0, bArr4, u163, 20);
                    System.arraycopy(bArr2, u163, bArr4, u163 + 20, length4 - u163);
                    int i18 = iFindElement + 4;
                    writeU32(bArr4, i18, readU32(bArr4, i18) + 20);
                    writeU16(bArr4, i15, u162 + 1);
                    writeU32(bArr4, 4, i17);
                    return bArr4;
                }
            }
        }
        return bArr;
    }

    private static String[] readStrings(byte[] bArr, int i, int i2, int i3, boolean z) {
        String[] strArr = new String[i2];
        for (int i4 = 0; i4 < i2; i4++) {
            int u32 = i + i3 + readU32(bArr, i + 28 + (i4 * 4));
            if (z) {
                int i5 = uleb(bArr, uleb(bArr, u32)[1])[1];
                int i6 = i5;
                while (bArr[i6] != 0) {
                    i6++;
                }
                try {
                    strArr[i4] = new String(bArr, i5, i6 - i5, "UTF-8");
                } catch (Exception unused) {
                    strArr[i4] = "";
                }
            } else {
                strArr[i4] = new String(bArr, u32 + 2, readU16(bArr, u32) * 2, StandardCharsets.UTF_16LE);
            }
        }
        return strArr;
    }

    private static int indexOf(String[] strArr, String str) {
        if (str == null) {
            return -1;
        }
        for (int i = 0; i < strArr.length; i++) {
            if (str.equals(strArr[i])) {
                return i;
            }
        }
        return -1;
    }

    private static byte[] buildPool(String[] strArr, byte[] bArr, boolean z, int i) throws IOException {
        ByteArrayOutputStream byteArrayOutputStream = new ByteArrayOutputStream();
        ByteArrayOutputStream byteArrayOutputStream2 = new ByteArrayOutputStream();
        for (String str : strArr) {
            writeU32(byteArrayOutputStream, byteArrayOutputStream2.size());
            if (z) {
                byte[] bytes = str.getBytes("UTF-8");
                writeUleb(byteArrayOutputStream2, str.length());
                writeUleb(byteArrayOutputStream2, bytes.length);
                byteArrayOutputStream2.write(bytes);
                byteArrayOutputStream2.write(0);
            } else {
                byte[] bytes2 = str.getBytes(StandardCharsets.UTF_16LE);
                writeU16(byteArrayOutputStream2, bytes2.length / 2);
                byteArrayOutputStream2.write(bytes2);
                byteArrayOutputStream2.write(0);
                byteArrayOutputStream2.write(0);
            }
        }
        ByteArrayOutputStream byteArrayOutputStream3 = new ByteArrayOutputStream();
        byteArrayOutputStream3.write(byteArrayOutputStream.toByteArray());
        for (int i2 = 0; i2 < i; i2++) {
            writeU32(byteArrayOutputStream3, 0);
        }
        byteArrayOutputStream3.write(byteArrayOutputStream2.toByteArray());
        if (bArr != null) {
            byteArrayOutputStream3.write(bArr);
        }
        while (byteArrayOutputStream3.size() % 4 != 0) {
            byteArrayOutputStream3.write(0);
        }
        return byteArrayOutputStream3.toByteArray();
    }

    private static int findElement(byte[] bArr, String str) throws IOException {
        int u32;
        int u322 = 8;
        String[] strings = readStrings(bArr, 8, readU32(bArr, 16), readU32(bArr, 28), (readU32(bArr, 24) & 256) != 0);
        int u323 = readU32(bArr, 12);
        while (true) {
            u323 += u322;
            if (u323 + 8 > bArr.length) {
                return -1;
            }
            int u16 = readU16(bArr, u323);
            u322 = readU32(bArr, u323 + 4);
            if (u16 == 258 && (u32 = readU32(bArr, u323 + 20)) >= 0 && u32 < strings.length && str.equals(strings[u32])) {
                return u323;
            }
        }
    }

    private static int readU16(byte[] bArr, int i) {
        return ((bArr[i + 1] & 255) << 8) | (bArr[i] & 255);
    }

    private static int readU32(byte[] bArr, int i) {
        return ((bArr[i + 3] & 255) << 24) | (bArr[i] & 255) | ((bArr[i + 1] & 255) << 8) | ((bArr[i + 2] & 255) << 16);
    }

    private static void writeU16(ByteArrayOutputStream byteArrayOutputStream, int i) {
        byteArrayOutputStream.write(i & 255);
        byteArrayOutputStream.write((i >>> 8) & 255);
    }

    private static void writeU32(ByteArrayOutputStream byteArrayOutputStream, int i) {
        byteArrayOutputStream.write(i & 255);
        byteArrayOutputStream.write((i >>> 8) & 255);
        byteArrayOutputStream.write((i >>> 16) & 255);
        byteArrayOutputStream.write((i >>> 24) & 255);
    }

    private static void writeU16(byte[] bArr, int i, int i2) {
        bArr[i] = (byte) (i2 & 255);
        bArr[i + 1] = (byte) ((i2 >>> 8) & 255);
    }

    private static void writeU32(byte[] bArr, int i, int i2) {
        bArr[i] = (byte) (i2 & 255);
        bArr[i + 1] = (byte) ((i2 >>> 8) & 255);
        bArr[i + 2] = (byte) ((i2 >>> 16) & 255);
        bArr[i + 3] = (byte) ((i2 >>> 24) & 255);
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

    private static void writeUleb(ByteArrayOutputStream byteArrayOutputStream, int i) {
        while (true) {
            int i2 = i & 0x7f;
            i >>>= 7;
            if (i != 0) {
                byteArrayOutputStream.write(i2 | 128);
            } else {
                byteArrayOutputStream.write(i2);
                return;
            }
        }
    }

    public static byte[] setAttributeById(byte[] bArr, String str, String str2, int i, int i2, int i3, String str3) throws IOException {
        int u32;
        int i4;
        int i5;
        if (bArr.length >= 8) {
            int i6 = 8;
            while (true) {
                if (i6 + 8 > bArr.length) {
                    i6 = -1;
                    u32 = 0;
                    break;
                }
                int u16 = readU16(bArr, i6);
                u32 = readU32(bArr, i6 + 4);
                if (u16 == 1) {
                    break;
                }
                i6 += u32;
            }
            if (i6 >= 0) {
                int i7 = i6 + 8;
                int u322 = readU32(bArr, i7);
                int i8 = i6 + 12;
                int u323 = readU32(bArr, i8);
                int i9 = i6 + 16;
                int u324 = readU32(bArr, i9);
                int i10 = i6 + 20;
                int u325 = readU32(bArr, i10);
                int i11 = i6 + 24;
                int u326 = readU32(bArr, i11);
                int i12 = u32;
                boolean z = (u324 & 256) != 0;
                String[] strings = readStrings(bArr, i6, u322, u325, z);
                byte[] bArrCopyOfRange = u323 > 0 ? Arrays.copyOfRange(bArr, i6 + u326, i6 + i12) : null;
                int iIndexOf = indexOf(strings, "http://schemas.android.com/apk/res/android");
                if (iIndexOf < 0) {
                    String[] strArr = (String[]) Arrays.copyOf(strings, strings.length + 1);
                    strArr[strings.length] = "http://schemas.android.com/apk/res/android";
                    iIndexOf = strArr.length - 1;
                    strings = strArr;
                }
                int i13 = iIndexOf;
                int iIndexOf2 = indexOf(strings, str2);
                if (iIndexOf2 < 0) {
                    String[] strArr2 = (String[]) Arrays.copyOf(strings, strings.length + 1);
                    strArr2[strings.length] = str2;
                    iIndexOf2 = strArr2.length - 1;
                    strings = strArr2;
                }
                int i14 = iIndexOf2;
                if (str3 != null) {
                    int iIndexOf3 = indexOf(strings, str3);
                    if (iIndexOf3 < 0) {
                        String[] strArr3 = (String[]) Arrays.copyOf(strings, strings.length + 1);
                        strArr3[strings.length] = str3;
                        iIndexOf3 = strArr3.length - 1;
                        strings = strArr3;
                    }
                    i4 = iIndexOf3;
                } else {
                    i4 = -1;
                }
                int i15 = (i2 != 3 || i4 < 0) ? i3 : i4;
                int i16 = u323 * 4;
                int length = (strings.length * 4) + i16 + 28;
                byte[] bArrBuildPool = buildPool(strings, bArrCopyOfRange, z, u323);
                int length2 = bArrBuildPool.length + 28;
                byte[] bArr2 = new byte[bArr.length + (bArrBuildPool.length - (i12 - 28))];
                System.arraycopy(bArr, 0, bArr2, 0, i6);
                writeU16(bArr2, i6, 1);
                int i17 = i6;
                writeU16(bArr2, i6 + 2, 28);
                writeU32(bArr2, i17 + 4, length2);
                writeU32(bArr2, i7, strings.length);
                writeU32(bArr2, i8, u323);
                writeU32(bArr2, i9, u324);
                writeU32(bArr2, i10, length);
                writeU32(bArr2, i11, length + (bArrBuildPool.length - i16));
                System.arraycopy(bArrBuildPool, 0, bArr2, i17 + 28, bArrBuildPool.length);
                int i18 = i17 + i12;
                System.arraycopy(bArr, i18, bArr2, ((i17 + length2) - i18) + i18, bArr.length - i18);
                byte[] bArrEnsureResourceMapEntry = ensureResourceMapEntry(bArr2, i14, i);
                int iFindElement = findElement(bArrEnsureResourceMapEntry, str);
                if (iFindElement >= 0) {
                    int i19 = iFindElement + 28;
                    int u162 = readU16(bArrEnsureResourceMapEntry, i19);
                    int u163 = readU16(bArrEnsureResourceMapEntry, iFindElement + 24);
                    int u164 = readU16(bArrEnsureResourceMapEntry, iFindElement + 26);
                    if (u164 < 20) {
                        u164 = 24;
                    }
                    int i20 = iFindElement + 16 + u163;
                    int i21 = u164 >= 24 ? 8 : 4;
                    int i22 = 0;
                    while (true) {
                        if (i22 >= u162) {
                            i22 = -1;
                            break;
                        }
                        int i23 = (i22 * u164) + i20;
                        if (u164 >= 24) {
                            if (readU32(bArrEnsureResourceMapEntry, i23) == i) {
                                break;
                            }
                        } else {
                            int u327 = readU32(bArrEnsureResourceMapEntry, i23 + i21);
                            if (u327 >= 0 && u327 < strings.length) {
                                if (str2.equals(strings[u327])) {
                                    break;
                                }
                            }
                        }
                        i22++;
                    }
                    if (i22 >= 0) {
                        int i24 = i20 + (i22 * u164) + i21;
                        writeU32(bArrEnsureResourceMapEntry, i24, i14);
                        writeU32(bArrEnsureResourceMapEntry, i24 + 4, i4);
                        bArrEnsureResourceMapEntry[i24 + 10] = 0;
                        bArrEnsureResourceMapEntry[i24 + 11] = (byte) i2;
                        writeU32(bArrEnsureResourceMapEntry, i24 + 12, i15);
                        writeU32(bArrEnsureResourceMapEntry, 4, bArrEnsureResourceMapEntry.length);
                        return bArrEnsureResourceMapEntry;
                    }
                    int i25 = i4;
                    int i26 = i15;
                    byte[] bArr3 = new byte[u164];
                    if (u164 >= 24) {
                        i5 = 0;
                        writeU32(bArr3, 0, i);
                        writeU32(bArr3, 4, i13);
                        writeU32(bArr3, 8, i14);
                        writeU32(bArr3, 12, i25);
                        bArr3[16] = 8;
                        bArr3[17] = 0;
                        bArr3[18] = 0;
                        bArr3[19] = (byte) i2;
                        writeU32(bArr3, 20, i26);
                    } else {
                        i5 = 0;
                        writeU32(bArr3, 0, i13);
                        writeU32(bArr3, 4, i14);
                        writeU32(bArr3, 8, i25);
                        bArr3[12] = 8;
                        bArr3[13] = 0;
                        bArr3[14] = 0;
                        bArr3[15] = (byte) i2;
                        writeU32(bArr3, 16, i26);
                    }
                    int i27 = i20 + (u162 * u164);
                    int length3 = bArrEnsureResourceMapEntry.length + u164;
                    byte[] bArr4 = new byte[length3];
                    System.arraycopy(bArrEnsureResourceMapEntry, i5, bArr4, i5, i27);
                    System.arraycopy(bArr3, i5, bArr4, i27, u164);
                    System.arraycopy(bArrEnsureResourceMapEntry, i27, bArr4, i27 + u164, bArrEnsureResourceMapEntry.length - i27);
                    int i28 = iFindElement + 4;
                    writeU32(bArr4, i28, readU32(bArr4, i28) + u164);
                    writeU16(bArr4, i19, u162 + 1);
                    writeU32(bArr4, 4, length3);
                    return bArr4;
                }
            }
        }
        return bArr;
    }

    private static byte[] ensureResourceMapEntry(byte[] bArr, int i, int i2) {
        int i3 = 0;
        int u32;
        int i4 = 8;
        while (true) {
            if (i4 + 8 > bArr.length) {
                i4 = -1;
                i3 = 0;
                u32 = 0;
                break;
            }
            int u16 = readU16(bArr, i4);
            u32 = readU32(bArr, i4 + 4);
            if (u32 <= 0) {
                break;
            }
            if (u16 == 384) {
                i3 = (u32 - 8) / 4;
                break;
            }
            i4 += u32;
        }
        if (i4 >= 0 && (i >= i3 || readU32(bArr, i4 + 8 + (i * 4)) != i2)) {
            int iMax = Math.max(i3, i + 1);
            int i5 = (iMax * 4) + 8;
            int length = bArr.length + (i5 - u32);
            byte[] bArr2 = new byte[length];
            System.arraycopy(bArr, 0, bArr2, 0, i4);
            writeU16(bArr2, i4, ChunkType.XML_RESOURCE_MAP);
            writeU16(bArr2, i4 + 2, 8);
            writeU32(bArr2, i4 + 4, i5);
            int i6 = 0;
            while (i6 < iMax) {
                int u322 = i6 < i3 ? readU32(bArr, i4 + 8 + (i6 * 4)) : 0;
                if (i6 == i) {
                    u322 = i2;
                }
                writeU32(bArr2, i4 + 8 + (i6 * 4), u322);
                i6++;
            }
            int i7 = u32 + i4;
            System.arraycopy(bArr, i7, bArr2, i4 + i5, bArr.length - i7);
            writeU32(bArr2, 4, length);
            return bArr2;
        }
        return bArr;
    }

    public static String getAttributeById(byte[] bArr, String str, String str2, int i) throws IOException {
        int u32;
        if (bArr.length < 8) {
            return null;
        }
        int i2 = 8;
        while (true) {
            if (i2 + 8 > bArr.length) {
                i2 = -1;
                break;
            }
            int u16 = readU16(bArr, i2);
            int u322 = readU32(bArr, i2 + 4);
            if (u16 == 1) {
                break;
            }
            i2 += u322;
        }
        if (i2 < 0) {
            return null;
        }
        String[] strings = readStrings(bArr, i2, readU32(bArr, i2 + 8), readU32(bArr, i2 + 20), (readU32(bArr, i2 + 16) & 256) != 0);
        int iFindElement = findElement(bArr, str);
        if (iFindElement < 0) {
            return null;
        }
        int u162 = readU16(bArr, iFindElement + 28);
        int u163 = readU16(bArr, iFindElement + 24);
        int u164 = readU16(bArr, iFindElement + 26);
        if (u164 < 20) {
            u164 = 24;
        }
        int i3 = iFindElement + 16 + u163;
        int i4 = u164 >= 24 ? 8 : 4;
        int i5 = u164 >= 24 ? 12 : 8;
        for (int i6 = 0; i6 < u162; i6++) {
            int i7 = (i6 * u164) + i3;
            if (u164 >= 24) {
                if (readU32(bArr, i7) == i) {
                    u32 = readU32(bArr, i7 + i5);
                    if (u32 >= 0 || u32 >= strings.length) {
                        return null;
                    }
                    return strings[u32];
                }
            } else {
                int u323 = readU32(bArr, i7 + i4);
                if (u323 >= 0 && u323 < strings.length && str2 != null && str2.equals(strings[u323])) {
                    u32 = readU32(bArr, i7 + i5);
                    if (u32 >= 0) {
                    }
                    return null;
                }
            }
        }
        return null;
    }

    public static byte[] addProvider(byte[] bArr, String str, String str2, String str3, boolean z, String[] strArr, String[] strArr2) throws IOException {
        LinkedHashSet linkedHashSet;
        int u32;
        String[] strArr3;
        byte[] bArrCopyOfRange;
        LinkedHashSet linkedHashSet2 = new LinkedHashSet();
        linkedHashSet2.add("provider");
        String str4 = "meta-data";
        linkedHashSet2.add("meta-data");
        String str5 = "http://schemas.android.com/apk/res/android";
        linkedHashSet2.add("http://schemas.android.com/apk/res/android");
        linkedHashSet2.add("name");
        linkedHashSet2.add("authorities");
        linkedHashSet2.add("initOrder");
        linkedHashSet2.add("exported");
        linkedHashSet2.add(ResTableEntry.NAME_value);
        linkedHashSet2.add(str);
        linkedHashSet2.add(str2);
        if (str3 != null) {
            linkedHashSet2.add(str3);
        }
        if (strArr != null) {
            for (int i = 0; i < strArr.length; i++) {
                linkedHashSet2.add(strArr[i]);
                if (strArr2 != null && i < strArr2.length) {
                    linkedHashSet2.add(strArr2[i]);
                }
            }
        }
        int i2 = 8;
        while (true) {
            linkedHashSet = linkedHashSet2;
            if (i2 + 8 > bArr.length) {
                i2 = -1;
                u32 = 0;
                break;
            }
            int u16 = readU16(bArr, i2);
            u32 = readU32(bArr, i2 + 4);
            if (u16 == 1) {
                break;
            }
            i2 += u32;
            linkedHashSet2 = linkedHashSet;
        }
        if (i2 >= 0) {
            int i3 = i2 + 8;
            int u322 = readU32(bArr, i3);
            int i4 = u32;
            int i5 = i2 + 12;
            int u323 = readU32(bArr, i5);
            int i6 = i2 + 16;
            int u324 = readU32(bArr, i6);
            int i7 = i2 + 20;
            int u325 = readU32(bArr, i7);
            int i8 = i2 + 24;
            int u326 = readU32(bArr, i8);
            boolean z2 = (u324 & 256) != 0;
            String[] strings = readStrings(bArr, i2, u322, u325, z2);
            if (u323 > 0) {
                int i9 = i2 + u326;
                strArr3 = strings;
                bArrCopyOfRange = Arrays.copyOfRange(bArr, i9, i2 + i4);
            } else {
                strArr3 = strings;
                bArrCopyOfRange = null;
            }
            ArrayList arrayList = new ArrayList(Arrays.asList(strArr3));
            Iterator it = linkedHashSet.iterator();
            while (it.hasNext()) {
                Iterator it2 = it;
                String str6 = (String) it.next();
                if (str6 == null) {
                    it = it2;
                } else {
                    String str7 = str4;
                    String str8 = str5;
                    if (indexOf((String[]) arrayList.toArray(new String[0]), str6) < 0) {
                        arrayList.add(str6);
                    }
                    str5 = str8;
                    it = it2;
                    str4 = str7;
                }
            }
            String str9 = str4;
            String str10 = str5;
            String[] strArr4 = (String[]) arrayList.toArray(new String[0]);
            int i10 = u323 * 4;
            int length = (strArr4.length * 4) + i10 + 28;
            byte[] bArrBuildPool = buildPool(strArr4, bArrCopyOfRange, z2, u323);
            int length2 = bArrBuildPool.length + 28;
            int length3 = bArr.length + (bArrBuildPool.length - (i4 - 28));
            byte[] bArr2 = new byte[length3];
            System.arraycopy(bArr, 0, bArr2, 0, i2);
            writeU16(bArr2, i2, 1);
            int i11 = i2;
            writeU16(bArr2, i2 + 2, 28);
            writeU32(bArr2, i11 + 4, length2);
            writeU32(bArr2, i3, strArr4.length);
            writeU32(bArr2, i5, u323);
            writeU32(bArr2, i6, u324);
            writeU32(bArr2, i7, length);
            writeU32(bArr2, i8, length + (bArrBuildPool.length - i10));
            System.arraycopy(bArrBuildPool, 0, bArr2, i11 + 28, bArrBuildPool.length);
            int i12 = i11 + i4;
            System.arraycopy(bArr, i12, bArr2, ((i11 + length2) - i12) + i12, bArr.length - i12);
            writeU32(bArr2, 4, length3);
            int iIndexOf = indexOf(strArr4, "provider");
            int iIndexOf2 = indexOf(strArr4, str9);
            int iIndexOf3 = indexOf(strArr4, str10);
            int iIndexOf4 = indexOf(strArr4, "name");
            int iIndexOf5 = indexOf(strArr4, "authorities");
            int iIndexOf6 = indexOf(strArr4, "initOrder");
            int iIndexOf7 = indexOf(strArr4, "exported");
            int iIndexOf8 = indexOf(strArr4, ResTableEntry.NAME_value);
            int iIndexOf9 = indexOf(strArr4, str);
            int iIndexOf10 = indexOf(strArr4, str2);
            ByteArrayOutputStream byteArrayOutputStream = new ByteArrayOutputStream();
            if (strArr != null) {
                int i13 = 0;
                while (i13 < strArr.length) {
                    String str11 = (strArr2 == null || i13 >= strArr2.length) ? "" : strArr2[i13];
                    int iIndexOf11 = indexOf(strArr4, strArr[i13]);
                    int iIndexOf12 = indexOf(strArr4, str11);
                    byteArrayOutputStream.write(startElement(iIndexOf2, new int[][]{new int[]{iIndexOf3, iIndexOf4, iIndexOf11, 3, iIndexOf11}, new int[]{iIndexOf3, iIndexOf8, iIndexOf12, 3, iIndexOf12}}));
                    byteArrayOutputStream.write(endElement(iIndexOf2));
                    i13++;
                    strArr4 = strArr4;
                }
            }
            byteArrayOutputStream.write(startElement(iIndexOf, new int[][]{new int[]{iIndexOf3, iIndexOf4, iIndexOf9, 3, iIndexOf9}, new int[]{iIndexOf3, iIndexOf5, iIndexOf10, 3, iIndexOf10}, new int[]{iIndexOf3, iIndexOf6, -1, 16, 100}, new int[]{iIndexOf3, iIndexOf7, -1, 18, z ? 1 : 0}}));
            byteArrayOutputStream.write(endElement(iIndexOf));
            byte[] byteArray = byteArrayOutputStream.toByteArray();
            int iFindElement = findElement(bArr2, "application");
            if (iFindElement >= 0) {
                int u327 = iFindElement + readU32(bArr2, iFindElement + 4);
                int length4 = length3 + byteArray.length;
                byte[] bArr3 = new byte[length4];
                System.arraycopy(bArr2, 0, bArr3, 0, u327);
                System.arraycopy(byteArray, 0, bArr3, u327, byteArray.length);
                System.arraycopy(bArr2, u327, bArr3, byteArray.length + u327, length3 - u327);
                writeU32(bArr3, 4, length4);
                return bArr3;
            }
        }
        return bArr;
    }

    private static byte[] startElement(int i, int[][] iArr) {
        ByteArrayOutputStream byteArrayOutputStream = new ByteArrayOutputStream();
        writeU16(byteArrayOutputStream, 258);
        writeU16(byteArrayOutputStream, 16);
        writeU32(byteArrayOutputStream, (iArr.length * 20) + 36);
        writeU32(byteArrayOutputStream, -1);
        writeU32(byteArrayOutputStream, -1);
        writeU32(byteArrayOutputStream, -1);
        writeU32(byteArrayOutputStream, i);
        writeU16(byteArrayOutputStream, 20);
        writeU16(byteArrayOutputStream, 20);
        writeU16(byteArrayOutputStream, iArr.length);
        writeU16(byteArrayOutputStream, 0);
        writeU16(byteArrayOutputStream, 0);
        writeU16(byteArrayOutputStream, 0);
        for (int[] iArr2 : iArr) {
            writeU32(byteArrayOutputStream, iArr2[0]);
            writeU32(byteArrayOutputStream, iArr2[1]);
            writeU32(byteArrayOutputStream, iArr2[2]);
            byteArrayOutputStream.write(8);
            byteArrayOutputStream.write(0);
            byteArrayOutputStream.write(0);
            byteArrayOutputStream.write(iArr2[3]);
            writeU32(byteArrayOutputStream, iArr2[4]);
        }
        return byteArrayOutputStream.toByteArray();
    }

    private static byte[] endElement(int i) {
        ByteArrayOutputStream byteArrayOutputStream = new ByteArrayOutputStream();
        writeU16(byteArrayOutputStream, ChunkType.XML_END_ELEMENT);
        writeU16(byteArrayOutputStream, 16);
        writeU32(byteArrayOutputStream, 24);
        writeU32(byteArrayOutputStream, -1);
        writeU32(byteArrayOutputStream, -1);
        writeU32(byteArrayOutputStream, -1);
        writeU32(byteArrayOutputStream, i);
        return byteArrayOutputStream.toByteArray();
    }
}
