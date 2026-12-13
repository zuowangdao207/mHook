package cn.mhook.npatch;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import cn.mhook.mhook.xposed.fix.ShareConstants;
import top.niunaijun.blackbox.core.system.JarConfig;

import org.jf.dexlib2.Opcodes;
import org.jf.dexlib2.dexbacked.DexBackedClassDef;
import org.jf.dexlib2.dexbacked.DexBackedDexFile;
import org.jf.dexlib2.writer.io.FileDataStore;
import org.jf.dexlib2.writer.pool.DexPool;

/**
 * 流式合并 + 按类去重 + DexPool 重建（附带回填 header/checksum）。
 * 输入：目录内的全部 *.dex（按体积降序，大类优先占坑）。
 * 输出：替换原 dex 文件为合并后的 classes.dex / classes2.dex ...，返回最终卷数。
 */
public final class DexMerger {

    public interface Log {
        void log(String s);
    }

    /** 单卷上限：类数 / 方法引用数 / 字段引用数，防止超过 dex 65536 限制 */
    private static final int VOLUME_MAX_CLASSES = 20000;
    private static final int VOLUME_MAX_METHODS = 55000;
    private static final int VOLUME_MAX_FIELDS = 55000;

    private DexMerger() {
    }

    static void say(Log log, String s) {
        if (log != null) {
            try {
                log.log(s);
            } catch (Throwable ignored) {
            }
        }
    }

    public static int merge(File dir, final Log log) {
        if (dir == null || !dir.isDirectory()) {
            return 0;
        }
        File[] files = dir.listFiles();
        if (files == null || files.length == 0) {
            return 0;
        }
        final ArrayList<File> dexList = new ArrayList<>();
        for (File f : files) {
            if (f.isFile() && f.getName().endsWith(ShareConstants.DEX_SUFFIX)) {
                dexList.add(f);
            }
        }
        if (dexList.isEmpty()) {
            return 0;
        }
        Collections.sort(dexList, new Comparator<File>() {
            @Override
            public int compare(File a, File b) {
                return Long.compare(b.length(), a.length());
            }
        });

        say(log, "共 " + dexList.size() + " 个 dex 待处理（流式合并，内存受限），开始检测去重 + 合并...");

        final long startMs = System.currentTimeMillis();
        final AtomicBoolean done = new AtomicBoolean(false);
        final AtomicInteger scanned = new AtomicInteger();
        final AtomicInteger written = new AtomicInteger();
        final AtomicInteger volumes = new AtomicInteger();
        final AtomicInteger phase = new AtomicInteger(0); // 0=扫描合并 1=替换落盘

        Thread progress = new Thread(new Runnable() {
            @Override
            public void run() {
                while (!done.get()) {
                    try {
                        Thread.sleep(JarConfig.MAX_RETRY_DELAY_MS);
                        if (done.get()) {
                            return;
                        }
                        long sec = (System.currentTimeMillis() - startMs) / 1000;
                        if (phase.get() == 0) {
                            DexMerger.say(log, "合并进行中：已 " + sec + "s（扫描 dex "
                                    + scanned.get() + "/" + dexList.size()
                                    + "，已写入 " + written.get() + " 个类，已分 " + volumes.get() + " 卷）");
                        } else {
                            DexMerger.say(log, "合并进行中：已 " + sec + "s（正在替换并落盘 " + volumes.get() + " 卷）");
                        }
                    } catch (Throwable unused) {
                        return;
                    }
                }
            }
        });
        progress.setDaemon(true);
        progress.start();

        try {
            int result = mergeInternal(dir, dexList, log, done, scanned, written, volumes, phase);
            done.set(true);
            return result;
        } catch (Throwable t) {
            done.set(true);
            say(log, "合并异常：" + t);
            return 0;
        }
    }

    private static int mergeInternal(File dir, ArrayList<File> dexList, final Log log,
                                     AtomicBoolean done, AtomicInteger scanned, AtomicInteger written,
                                     AtomicInteger volumes, AtomicInteger phase) throws Exception {
        File tmp = new File(dir, "merged_tmp");
        deleteRecursive(tmp);
        if (!tmp.mkdirs()) {
            say(log, "无法创建合并临时目录");
            done.set(true);
            return 0;
        }

        Set<String> seen = new HashSet<>();
        ArrayList<File> volumeFiles = new ArrayList<>();
        DexPool pool = null;
        int volClasses = 0;
        int volMethods = 0;
        int volFields = 0;
        int volIndex = 1;

        try {
            for (File dexFile : dexList) {
                scanned.incrementAndGet();
                DexBackedDexFile dex;
                try {
                    byte[] data = readAll(dexFile);
                    dex = new DexBackedDexFile(Opcodes.getDefault(), data);
                } catch (Throwable th) {
                    say(log, "[合并] 跳过损坏 dex：" + dexFile.getName() + "（" + th + "）");
                    continue;
                }
                for (DexBackedClassDef def : dex.getClasses()) {
                    String desc = def.getType();
                    if (!seen.add(desc)) {
                        continue; // 按类去重：体积大的 dex 优先占坑
                    }
                    if (pool == null) {
                        pool = new DexPool(Opcodes.getDefault());
                        volClasses = 0;
                        volMethods = 0;
                        volFields = 0;
                    }
                    pool.internClass(def);
                    volClasses++;
                    volMethods += countIterable(def.getDirectMethods()) + countIterable(def.getVirtualMethods());
                    volFields += countIterable(def.getStaticFields()) + countIterable(def.getInstanceFields());
                    written.incrementAndGet();

                    if (volClasses >= VOLUME_MAX_CLASSES
                            || volMethods >= VOLUME_MAX_METHODS
                            || volFields >= VOLUME_MAX_FIELDS) {
                        File vol = new File(tmp, "vol_" + volIndex + ".dex");
                        pool.writeTo(new FileDataStore(vol));
                        volumeFiles.add(vol);
                        volumes.incrementAndGet();
                        say(log, "[合并] 卷 " + volIndex + " 落盘：" + volClasses + " 类 / "
                                + volMethods + " 方法 / " + volFields + " 字段");
                        pool = null;
                        volIndex++;
                    }
                }
            }
            if (pool != null) {
                File vol = new File(tmp, "vol_" + volIndex + ".dex");
                pool.writeTo(new FileDataStore(vol));
                volumeFiles.add(vol);
                volumes.incrementAndGet();
                say(log, "[合并] 卷 " + volIndex + " 落盘：" + volClasses + " 类 / "
                        + volMethods + " 方法 / " + volFields + " 字段");
                pool = null;
            }
        } finally {
            if (pool != null) {
                // 异常路径：尽量把残余卷落盘，避免白跑
                try {
                    File vol = new File(tmp, "vol_" + volIndex + ".dex");
                    pool.writeTo(new FileDataStore(vol));
                    volumeFiles.add(vol);
                    volumes.incrementAndGet();
                } catch (Throwable ignored) {
                }
            }
        }

        if (volumeFiles.isEmpty()) {
            say(log, "[合并] 没有可合并的类，保持原样");
            deleteRecursive(tmp);
            done.set(true);
            return 0;
        }

        phase.set(1);
        say(log, "[合并] 合并完成：原始 " + dexList.size() + " 个 dex -> " + volumeFiles.size()
                + " 个卷，开始替换落盘...");

        // 替换落盘：删原 dex，卷改名 classes.dex / classes2.dex ...
        for (File f : dexList) {
            f.delete();
        }
        int n = 1;
        for (File vol : volumeFiles) {
            File target = new File(dir, n == 1 ? "classes.dex" : "classes" + n + ".dex");
            if (!vol.renameTo(target)) {
                copyFile(vol, target);
                vol.delete();
            }
            n++;
        }
        deleteRecursive(tmp);
        say(log, "[合并] 落盘完成：最终 " + volumeFiles.size() + " 个 dex");
        done.set(true);
        return volumeFiles.size();
    }

    private static int countIterable(Iterable<?> it) {
        int n = 0;
        for (Object ignored : it) {
            n++;
        }
        return n;
    }

    private static byte[] readAll(File f) throws IOException {
        FileInputStream in = new FileInputStream(f);
        try {
            byte[] buf = new byte[(int) f.length()];
            int off = 0;
            while (off < buf.length) {
                int r = in.read(buf, off, buf.length - off);
                if (r < 0) {
                    break;
                }
                off += r;
            }
            return buf;
        } finally {
            in.close();
        }
    }

    private static void copyFile(File src, File dst) throws IOException {
        FileInputStream in = new FileInputStream(src);
        FileOutputStream out = new FileOutputStream(dst);
        try {
            byte[] buf = new byte[65536];
            int r;
            while ((r = in.read(buf)) > 0) {
                out.write(buf, 0, r);
            }
        } finally {
            in.close();
            out.close();
        }
    }

    private static void deleteRecursive(File f) {
        if (f == null || !f.exists()) {
            return;
        }
        File[] children = f.listFiles();
        if (children != null) {
            for (File c : children) {
                deleteRecursive(c);
            }
        }
        f.delete();
    }
}
