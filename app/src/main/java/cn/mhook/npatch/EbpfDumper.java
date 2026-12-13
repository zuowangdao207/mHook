package cn.mhook.npatch;

import android.content.Context;
import android.os.Build;
import cn.mhook.mhook.xposed.fix.ShareConstants;
import cn.mhook.msu.su;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.concurrent.atomic.AtomicBoolean;

/* loaded from: /tmp/out219/classes.dex */
public final class EbpfDumper {
    private static final String REMOTE = "/data/local/tmp/eBPFDexDumper";
    private static final String REMOTE_OUT = "/data/local/tmp/ebpf_out";
    private static final String SD_OUT = "/sdcard/Download/mhook_ebpf";

    public interface Log {
        void log(String str);
    }

    public interface Tick {
        void onTick(int i);
    }

    private EbpfDumper() {
    }

    public static boolean isSupported() {
        if (Build.SUPPORTED_ABIS == null) {
            return false;
        }
        for (String str : Build.SUPPORTED_ABIS) {
            if ("arm64-v8a".equals(str)) {
                return true;
            }
        }
        return false;
    }

    public static boolean hasRoot() {
        String output = su.getOutput("id");
        return output != null && output.contains("uid=0");
    }

    private static void say(Log log, String str) {
        if (log != null) {
            log.log(str);
        }
    }

    private static File localBinary(Context context, Log log) {
        File file = new File(context.getFilesDir(), "ebpf");
        if (!file.exists() && !file.mkdirs()) {
            say(log, "无法创建目录 " + file);
            return null;
        }
        File file2 = new File(file, "eBPFDexDumper");
        if (!file2.isFile() || file2.length() <= 100000) {
            File file3 = new File(file, "eBPFDexDumper.tmp");
            try {
                InputStream inputStreamOpen = context.getAssets().open("ebpf/eBPFDexDumper");
                try {
                    FileOutputStream fileOutputStream = new FileOutputStream(file3);
                    try {
                        byte[] bArr = new byte[65536];
                        while (true) {
                            int i = inputStreamOpen.read(bArr);
                            if (i <= 0) {
                                break;
                            }
                            fileOutputStream.write(bArr, 0, i);
                        }
                        fileOutputStream.close();
                        if (inputStreamOpen != null) {
                            inputStreamOpen.close();
                        }
                        if (file2.exists()) {
                            file2.delete();
                        }
                        if (!file3.renameTo(file2)) {
                            file3.delete();
                            say(log, "重命名 eBPF 工具失败");
                            return null;
                        }
                    } finally {
                    }
                } finally {
                }
            } catch (Throwable th) {
                Err.log(th);
                say(log, "部署失败，任务已中止");
                try {
                    file3.delete();
                } catch (Throwable unused) {
                }
                return null;
            }
        }
        return file2;
    }

    public static boolean deploy(Context context, Log log) {
        File fileLocalBinary = localBinary(context, log);
        boolean z = false;
        if (fileLocalBinary == null) {
            return false;
        }
        if (!hasRoot()) {
            say(log, "需要 root 权限");
            return false;
        }
        su.getOutput("cp \"" + fileLocalBinary.getAbsolutePath() + "\" /data/local/tmp/eBPFDexDumper && chmod 755 /data/local/tmp/eBPFDexDumper && chcon u:object_r:shell_exec:s0 /data/local/tmp/eBPFDexDumper 2>/dev/null; true");
        String output = su.getOutput("test -x /data/local/tmp/eBPFDexDumper && echo MHOOK_OK || echo MHOOK_NO");
        if (output == null || !output.contains("MHOOK_OK")) {
            say(log, "直接部署失败，尝试经 sdcard 中转...");
            File file = new File("/sdcard/Download/.mhook_ebpf_bin");
            if (copyFile(fileLocalBinary, file)) {
                su.getOutput("cp \"" + file.getAbsolutePath() + "\" /data/local/tmp/eBPFDexDumper && chmod 755 /data/local/tmp/eBPFDexDumper");
                try {
                    file.delete();
                } catch (Throwable unused) {
                }
                output = su.getOutput("test -x /data/local/tmp/eBPFDexDumper && echo MHOOK_OK || echo MHOOK_NO");
            }
        }
        if (output != null && output.contains("MHOOK_OK")) {
            z = true;
        }
        say(log, z ? "eBPF 工具已就绪：/data/local/tmp/eBPFDexDumper" : "eBPF 工具部署失败");
        return z;
    }

    public static int dump(Context context, String str, File file, int i, Log log) {
        return dump(context, str, file, i, log, null);
    }

    public static int dump(Context context, String str, File file, int i, Log log, final Tick tick) {
        if (str == null || str.isEmpty()) {
            say(log, "未知包名，无法 eBPF 脱壳");
            return 0;
        }
        if (!deploy(context, log)) {
            return 0;
        }
        say(log, "前台启动应用：" + str);
        su.getOutput("monkey -p " + str + " -c android.intent.category.LAUNCHER 1");
        try {
            Thread.sleep(3000L);
        } catch (Throwable unused) {
        }
        say(log, "eBPF 探针挂载中，抓取 " + i + "s（请保持应用在前台，多切换页面）...");
        final long jCurrentTimeMillis = System.currentTimeMillis() + (i * 1000);
        final AtomicBoolean atomicBoolean = new AtomicBoolean(false);
        if (tick != null) {
            Thread thread = new Thread(new Runnable() { // from class: cn.mhook.npatch.EbpfDumper.1
                @Override // java.lang.Runnable
                public void run() {
                    while (!atomicBoolean.get()) {
                        try {
                            tick.onTick((int) Math.max(0L, (jCurrentTimeMillis - System.currentTimeMillis()) / 1000));
                        } catch (Throwable unused2) {
                        }
                        try {
                            Thread.sleep(1000L);
                        } catch (Throwable unused3) {
                        }
                    }
                }
            });
            thread.setDaemon(true);
            thread.start();
        }
        String output = su.getOutput("rm -rf /data/local/tmp/ebpf_out; timeout " + i + " /data/local/tmp/eBPFDexDumper dump -n " + str + " -o /data/local/tmp/ebpf_out --auto-fix");
        atomicBoolean.set(true);
        say(log, "抓取结束，正在回填/修复 dex...");
        if (output != null && !output.isEmpty()) {
            String[] strArrSplit = output.split("\n");
            for (int iMax = Math.max(0, strArrSplit.length - 12); iMax < strArrSplit.length; iMax++) {
                String strTrim = strArrSplit[iMax].trim();
                if (!strTrim.isEmpty()) {
                    say(log, "  " + strTrim);
                }
            }
        }
        String output2 = su.getOutput("rm -rf /sdcard/Download/mhook_ebpf/" + str + "; mkdir -p /sdcard/Download/mhook_ebpf/" + str + "; cp -f /data/local/tmp/ebpf_out/" + str + "/repair/*.dex /sdcard/Download/mhook_ebpf/" + str + "/ 2>/dev/null; cp -f /data/local/tmp/ebpf_out/" + str + "/*.dex /sdcard/Download/mhook_ebpf/" + str + "/ 2>/dev/null; ls /sdcard/Download/mhook_ebpf/" + str + " 2>/dev/null | wc -l");
        if (file.exists()) {
            deleteRecursive(file);
        }
        file.mkdirs();
        int iCopyDex = copyDex(new File(SD_OUT, str), file);
        if (iCopyDex > 0) {
            su.getOutput("rm -rf /sdcard/Download/mhook_ebpf /data/local/tmp/ebpf_out 2>/dev/null; true");
        }
        su.getOutput("am force-stop " + str + " 2>/dev/null; true");
        say(log, "eBPF 脱壳结束：拷回 " + iCopyDex + " 个 dex" + (output2 != null ? "（设备端 " + output2.trim() + " 个文件）" : ""));
        return iCopyDex;
    }

    private static boolean copyFile(File file, File file2) {
        try {
            FileInputStream fileInputStream = new FileInputStream(file);
            try {
                FileOutputStream fileOutputStream = new FileOutputStream(file2);
                try {
                    byte[] bArr = new byte[65536];
                    while (true) {
                        int i = fileInputStream.read(bArr);
                        if (i <= 0) {
                            fileOutputStream.close();
                            fileInputStream.close();
                            return true;
                        }
                        fileOutputStream.write(bArr, 0, i);
                    }
                } finally {
                }
            } finally {
            }
        } catch (Throwable unused) {
            return false;
        }
    }

    private static int copyDex(File file, File file2) {
        File[] fileArrListFiles = file == null ? null : file.listFiles();
        if (fileArrListFiles == null) {
            return 0;
        }
        int i = 0;
        for (File file3 : fileArrListFiles) {
            if (file3.isFile() && file3.getName().endsWith(ShareConstants.DEX_SUFFIX) && copyFile(file3, new File(file2, file3.getName()))) {
                i++;
            }
        }
        return i;
    }

    private static void deleteRecursive(File file) {
        File[] fileArrListFiles;
        if (file == null) {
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
