package cn.mhook.npatch;

import cn.mhook.mhook.xposed.fix.ShareConstants;
import java.io.File;
import java.io.FileInputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import net.lingala.zip4j.util.InternalZipConstants;
import org.jf.dexlib2.Opcodes;
import org.jf.dexlib2.dexbacked.DexBackedClassDef;
import org.jf.dexlib2.dexbacked.DexBackedDexFile;
import org.jf.dexlib2.iface.ClassDef;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.writer.io.FileDataStore;
import org.jf.dexlib2.writer.pool.DexPool;
import top.niunaijun.blackbox.core.system.JarConfig;

/* loaded from: /tmp/out219/classes.dex */
public final class DexMerger {

    public interface Log {
        void log(String str);
    }

    private DexMerger() {
    }

    /* JADX WARN: Multi-variable type inference failed */
    /* JADX WARN: Type inference failed for: r11v1 */
    /* JADX WARN: Type inference failed for: r11v10 */
    /* JADX WARN: Type inference failed for: r11v11 */
    /* JADX WARN: Type inference failed for: r11v12 */
    /* JADX WARN: Type inference failed for: r11v13 */
    /* JADX WARN: Type inference failed for: r11v15 */
    /* JADX WARN: Type inference failed for: r11v2, types: [boolean] */
    /* JADX WARN: Type inference failed for: r11v22 */
    /* JADX WARN: Type inference failed for: r11v23 */
    /* JADX WARN: Type inference failed for: r11v3 */
    /* JADX WARN: Type inference failed for: r11v4, types: [java.util.List] */
    /* JADX WARN: Type inference failed for: r11v5, types: [boolean, int] */
    /* JADX WARN: Type inference failed for: r11v6 */
    /* JADX WARN: Type inference failed for: r11v7 */
    /* JADX WARN: Type inference failed for: r11v8 */
    /* JADX WARN: Type inference failed for: r11v9 */
    /* JADX WARN: Type inference failed for: r1v10 */
    /* JADX WARN: Type inference failed for: r1v11 */
    /* JADX WARN: Type inference failed for: r1v12, types: [java.io.File] */
    /* JADX WARN: Type inference failed for: r1v14 */
    /* JADX WARN: Type inference failed for: r1v15, types: [java.io.File] */
    /* JADX WARN: Type inference failed for: r1v16 */
    /* JADX WARN: Type inference failed for: r1v17 */
    /* JADX WARN: Type inference failed for: r1v18 */
    /* JADX WARN: Type inference failed for: r1v19 */
    /* JADX WARN: Type inference failed for: r1v20 */
    /* JADX WARN: Type inference failed for: r1v21 */
    /* JADX WARN: Type inference failed for: r1v23 */
    /* JADX WARN: Type inference failed for: r1v24 */
    /* JADX WARN: Type inference failed for: r1v26 */
    /* JADX WARN: Type inference failed for: r1v42 */
    /* JADX WARN: Type inference failed for: r1v43 */
    /* JADX WARN: Type inference failed for: r1v44 */
    /* JADX WARN: Type inference failed for: r1v9 */
    /* JADX WARN: Type inference failed for: r2v2, types: [java.util.concurrent.atomic.AtomicBoolean] */
    /* JADX WARN: Type inference failed for: r5v1, types: [java.util.concurrent.atomic.AtomicInteger] */
    public static int merge(File file, Log log) {
        int i;
        int i2;
        int i3;
        int i4;
        ArrayList arrayList;
        File file2;
        File file3;
        int i5;
        File file4;
        int i6;
        ArrayList arrayList2;
        int i7;
        final Log log2 = log;
        if (file == null || !file.isDirectory()) {
            return 0;
        }
        File[] fileArrListFiles = file.listFiles();
        if (fileArrListFiles == null || fileArrListFiles.length == 0) {
            return 0;
        }
        final ArrayList arrayList3 = new ArrayList();
        for (File file5 : fileArrListFiles) {
            if (file5.isFile() && file5.getName().endsWith(ShareConstants.DEX_SUFFIX)) {
                arrayList3.add(file5);
            }
        }
        if (arrayList3.isEmpty()) {
            return 0;
        }
        Collections.sort(arrayList3, new Comparator<File>() { // from class: cn.mhook.npatch.DexMerger.1
            @Override // java.util.Comparator
            public int compare(File file6, File file7) {
                return Long.compare(file7.length(), file6.length());
            }
        });
        final long jCurrentTimeMillis = System.currentTimeMillis();
        final AtomicBoolean atomicBoolean = new AtomicBoolean(false);
        final AtomicInteger atomicInteger = new AtomicInteger();
        final AtomicInteger atomicInteger2 = new AtomicInteger();
        final AtomicInteger atomicInteger3 = new AtomicInteger();
        final AtomicInteger atomicInteger4 = new AtomicInteger(0);
        say(log2, "共 " + arrayList3.size() + " 个 dex 待处理（流式合并，内存受限），开始检测去重 + 合并...");
        Thread thread = new Thread(new Runnable() { // from class: cn.mhook.npatch.DexMerger.2
            @Override // java.lang.Runnable
            public void run() {
                while (!atomicBoolean.get()) {
                    try {
                        Thread.sleep(JarConfig.MAX_RETRY_DELAY_MS);
                        if (atomicBoolean.get()) {
                            return;
                        }
                        long jCurrentTimeMillis2 = (System.currentTimeMillis() - jCurrentTimeMillis) / 1000;
                        if (atomicInteger4.get() == 0) {
                            DexMerger.say(log2, "合并进行中：已 " + jCurrentTimeMillis2 + "s（扫描 dex " + atomicInteger.get() + InternalZipConstants.ZIP_FILE_SEPARATOR + arrayList3.size() + "，已写入 " + atomicInteger2.get() + " 个类，已分 " + atomicInteger3.get() + " 卷）");
                        } else {
                            DexMerger.say(log2, "合并进行中：已 " + jCurrentTimeMillis2 + "s（正在替换并落盘 " + atomicInteger3.get() + " 卷）");
                        }
                    } catch (Throwable unused) {
                        return;
                    }
                }
            }
        });
        byte[] all = 1;
        all = 1;
        thread.setDaemon(true);
        thread.start();
        File file6 = new File(file, "merged_tmp");
        ArrayList<File> arrayList4 = new ArrayList();
        try {
            deleteRecursive(file6);
            if (!file6.mkdirs()) {
                say(log2, "无法创建合并临时目录");
                atomicBoolean.set(true);
                return 0;
            }
            HashSet hashSet = new HashSet();
            ArrayList arrayList5 = new ArrayList();
            Iterator it = arrayList3.iterator();
            i = 0;
            int i8 = 0;
            int i9 = 0;
            int i10 = 0;
            ArrayList r11 = arrayList5;
            int iFlushVolume = 0;
            while (it.hasNext()) {
                try {
                    try {
                        i4 = all;
                        try {
                            all = readAll((File) it.next());
                            file2 = file6;
                        } catch (Throwable unused) {
                            all = file6;
                            arrayList = r11;
                            r11 = i4;
                            i8++;
                            atomicInteger.incrementAndGet();
                        }
                    } catch (Throwable th) {
                        th = th;
                        r11 = all;
                        all = file6;
                    }
                } catch (Throwable th2) {
                    th = th2;
                    r11 = all;
                    all = file6;
                    try {
                        android.util.Log.e("DexMerger", "merge failed", th);
                        deleteRecursive(all);
                        android.util.Log.e("mhook.internal", String.valueOf(th), th);
                        say(log2, "合并失败，任务已中止");
                        return i;
                    } finally {
                        atomicBoolean.set(r11);
                    }
                }
                try {
                    ArrayList arrayList6 = arrayList4;
                    if (all.length >= 112 && all[0] == 'd' && all[i4] == 'e' && all[2] == 'x') {
                        try {
                            Iterator<? extends DexBackedClassDef> it2 = new DexBackedDexFile(Opcodes.getDefault(), all).getClasses().iterator();
                            int iMax = i10;
                            while (it2.hasNext()) {
                                try {
                                    DexBackedClassDef next = it2.next();
                                    Iterator<? extends DexBackedClassDef> it3 = it2;
                                    if (hashSet.add(next.getType())) {
                                        r11.add(next);
                                        int iMethodCount = methodCount(next);
                                        int i11 = i4;
                                        try {
                                            iMax += Math.max(iMethodCount, i11);
                                            i4 = i11;
                                        } catch (Throwable unused2) {
                                            i10 = iMax;
                                            arrayList = r11;
                                            file3 = file2;
                                            i5 = i11;
                                            arrayList4 = arrayList6;
                                            i8++;
                                            all = file3;
                                            r11 = i5;
                                            atomicInteger.incrementAndGet();
                                            ArrayList arrayList7 = arrayList;
                                            file6 = all;
                                            all = r11;
                                            r11 = arrayList7;
                                            log2 = log;
                                        }
                                    } else {
                                        i9++;
                                    }
                                    it2 = it3;
                                } catch (Throwable unused3) {
                                    i10 = iMax;
                                    arrayList = r11;
                                    file3 = file2;
                                    i5 = i4;
                                    arrayList4 = arrayList6;
                                    i8++;
                                    all = file3;
                                    r11 = i5;
                                    atomicInteger.incrementAndGet();
                                    ArrayList arrayList72 = arrayList;
                                    file6 = all;
                                    all = r11;
                                    r11 = arrayList72;
                                    log2 = log;
                                }
                            }
                            int i12 = i4;
                            if (iMax >= 55000) {
                                i10 = iMax;
                                arrayList = r11;
                                file3 = file2;
                                i5 = i12;
                                arrayList4 = arrayList6;
                                try {
                                    iFlushVolume += flushVolume(file3, arrayList, arrayList4, atomicInteger3, atomicInteger2, log2);
                                    arrayList2 = new ArrayList();
                                    i7 = 0;
                                    file4 = file3;
                                    i6 = i5;
                                } catch (Throwable unused4) {
                                    i8++;
                                    all = file3;
                                    r11 = i5;
                                    atomicInteger.incrementAndGet();
                                    ArrayList arrayList722 = arrayList;
                                    file6 = all;
                                    all = r11;
                                    r11 = arrayList722;
                                    log2 = log;
                                }
                            } else {
                                int i13 = iMax;
                                ArrayList arrayList8 = r11;
                                file4 = file2;
                                i6 = i12;
                                arrayList4 = arrayList6;
                                arrayList2 = arrayList8;
                                i7 = i13;
                            }
                            i10 = i7;
                            arrayList = arrayList2;
                            all = file4;
                            r11 = i6;
                        } catch (Throwable unused5) {
                        }
                        try {
                            atomicInteger.incrementAndGet();
                        } catch (Throwable th3) {
                            th = th3;
                        }
                    } else {
                        arrayList = r11;
                        all = file2;
                        r11 = i4;
                        arrayList4 = arrayList6;
                        i8++;
                        atomicInteger.incrementAndGet();
                    }
                    ArrayList arrayList7222 = arrayList;
                    file6 = all;
                    all = r11;
                    r11 = arrayList7222;
                    log2 = log;
                } catch (Throwable th4) {
                    th = th4;
                    all = file2;
                    r11 = i4;
                    log2 = log;
                    android.util.Log.e("DexMerger", "merge failed", th);
                    deleteRecursive(all);
                    android.util.Log.e("mhook.internal", String.valueOf(th), th);
                    say(log2, "合并失败，任务已中止");
                    return i;
                }
            }
            List list = r11;
            r11 = all;
            all = file6;
            int i14 = i8;
            if (list.isEmpty()) {
                i2 = i14;
                log2 = log;
            } else {
                i2 = i14;
                log2 = log;
                try {
                    iFlushVolume += flushVolume(all, list, arrayList4, atomicInteger3, atomicInteger2, log2);
                    new ArrayList();
                } catch (Throwable th5) {
                    th = th5;
                    android.util.Log.e("DexMerger", "merge failed", th);
                    deleteRecursive(all);
                    android.util.Log.e("mhook.internal", String.valueOf(th), th);
                    say(log2, "合并失败，任务已中止");
                    return i;
                }
            }
            int i15 = iFlushVolume;
            say(log2, "检测完成：扫描 " + atomicInteger.get() + " 个 dex / 损坏 " + i2 + " 个；类去重 " + i9 + " 个，写入 " + atomicInteger2.get() + " 个类，分 " + arrayList4.size() + " 卷" + (i15 > 0 ? "，跳过写不出的类 " + i15 + " 个" : ""));
            if (arrayList4.isEmpty()) {
                deleteRecursive(all);
                say(log2, "合并失败：没有产出");
                return 0;
            }
            atomicInteger4.set(r11);
            File[] fileArrListFiles2 = file.listFiles();
            if (fileArrListFiles2 != null) {
                i3 = 0;
                for (File file7 : fileArrListFiles2) {
                    if (file7.isFile() && file7.getName().endsWith(ShareConstants.DEX_SUFFIX) && file7.delete()) {
                        i3++;
                    }
                }
            } else {
                i3 = 0;
            }
            int i16 = 0;
            for (File file8 : arrayList4) {
                if (file8.isFile() && file8.getName().endsWith(ShareConstants.DEX_SUFFIX)) {
                    File file9 = new File(file, i16 == 0 ? "classes.dex" : "classes" + (i16 + 1) + ShareConstants.DEX_SUFFIX);
                    if (file9.exists()) {
                        file9.delete();
                    }
                    if (file8.renameTo(file9)) {
                        i16++;
                    }
                }
            }
            deleteRecursive(all);
            say(log2, "合并修复完成：" + i3 + " 个输入 dex -> " + i16 + " 个 dex（耗时 " + ((System.currentTimeMillis() - jCurrentTimeMillis) / 1000) + "s，" + atomicInteger2.get() + " 个类）");
            return i16;
        } catch (Throwable th6) {
            th = th6;
            i = 0;
        }
    }

    private static int flushVolume(File file, List<ClassDef> list, List<File> list2, AtomicInteger atomicInteger, AtomicInteger atomicInteger2, Log log) {
        if (list == null || list.isEmpty()) {
            return 0;
        }
        File file2 = new File(file, "part" + list2.size() + ShareConstants.DEX_SUFFIX);
        try {
            DexPool dexPool = new DexPool(Opcodes.getDefault());
            Iterator<ClassDef> it = list.iterator();
            while (it.hasNext()) {
                dexPool.internClass(it.next());
            }
            dexPool.writeTo(new FileDataStore(file2));
            list2.add(file2);
            atomicInteger.incrementAndGet();
            atomicInteger2.addAndGet(list.size());
            say(log, "已写出第 " + list2.size() + " 卷：" + file2.getName() + "（" + list.size() + " 个类）");
            return 0;
        } catch (Throwable unused) {
            if (list.size() <= 1) {
                say(log, "跳过 1 个无法写出的类：" + list.get(0).getType());
                return 1;
            }
            int size = list.size() / 2;
            return flushVolume(file, new ArrayList(list.subList(0, size)), list2, atomicInteger, atomicInteger2, log) + flushVolume(file, new ArrayList(list.subList(size, list.size())), list2, atomicInteger, atomicInteger2, log);
        }
    }

    private static int methodCount(ClassDef classDef) {
        int i = 0;
        try {
            for (Method method : classDef.getMethods()) {
                i++;
            }
        } catch (Throwable unused) {
        }
        return i;
    }

    /* JADX INFO: Access modifiers changed from: private */
    public static void say(Log log, String str) {
        android.util.Log.i("DexMerger", str);
        if (log != null) {
            log.log(str);
        }
    }

    private static byte[] readAll(File file) throws Exception {
        int length = (int) file.length();
        byte[] bArr = new byte[length];
        FileInputStream fileInputStream = new FileInputStream(file);
        int i = 0;
        while (i < length) {
            try {
                int i2 = fileInputStream.read(bArr, i, length - i);
                if (i2 <= 0) {
                    break;
                }
                i += i2;
            } catch (Throwable th) {
                try {
                    fileInputStream.close();
                } catch (Throwable th2) {
                    th.addSuppressed(th2);
                }
                throw th;
            }
        }
        fileInputStream.close();
        return bArr;
    }

    private static void deleteRecursive(File file) {
        File[] fileArrListFiles;
        if (file == null || !file.exists()) {
            return;
        }
        if (file.isDirectory() && (fileArrListFiles = file.listFiles()) != null) {
            for (File file2 : fileArrListFiles) {
                deleteRecursive(file2);
            }
        }
        file.delete();
    }
}
