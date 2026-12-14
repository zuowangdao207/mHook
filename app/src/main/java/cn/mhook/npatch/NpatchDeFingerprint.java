package cn.mhook.npatch;

import java.io.File;
import java.io.FileOutputStream;
import java.util.Enumeration;
import java.util.Locale;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * NPatch 指纹清理：重打包产物里的框架痕迹会让目标应用或检测工具直接判定为被改包。
 * <p>
 * 处理面：
 * 1) zip 条目路径：assets/npatch/** → assets/mhpk/**，libs 内 lspatch/npatch 命名 → mhpk；
 * 2) AndroidManifest.xml：用 {@link AxmlPatch#replaceString} 替换 npatch / lspatch 字串
 *    （provider authority、进程名、meta-data key 都会带框架名）。
 * <p>
 * 必须在重签名之前执行，否则改动会让 v2/v3 签名失效。
 */
public class NpatchDeFingerprint {

    private static final String[][] REPLACE = {
            {"npatch", "mhpk"},
            {"NPatch", "MHpk"},
            {"lspatch", "mhookp"},
            {"LSPatch", "MhookP"},
            {"lspd", "mhpd"},
            {"LSPosed", "Mhooked"},
    };

    public static File clean(File apk, File out) throws Exception {
        ZipFile zf = new ZipFile(apk);
        ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(out));
        try {
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                String name = e.getName();
                byte[] data = NativeBypassInjector.readAll(zf.getInputStream(e));
                if (name.equals("AndroidManifest.xml")) {
                    data = patchManifest(data);
                }
                String newName = renamePath(name);
                ZipEntry ne = new ZipEntry(newName);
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
        return out;
    }

    /** 条目路径改名：只动框架名，不动扩展名与目录层级。 */
    public static String renamePath(String path) {
        String lower = path.toLowerCase(Locale.US);
        if (!lower.contains("npatch") && !lower.contains("lspatch") && !lower.contains("lspd")) return path;
        String p = path;
        p = p.replace("npatch", "mhpk").replace("NPatch", "MHpk");
        p = p.replace("lspatch", "mhookp").replace("LSPatch", "MhookP");
        p = p.replace("lspd", "mhpd");
        return p;
    }

    static byte[] patchManifest(byte[] manifest) {
        byte[] cur = manifest;
        for (String[] pair : REPLACE) {
            try {
                cur = AxmlPatch.replaceString(cur, pair[0], pair[1]);
            } catch (Throwable ignored) {
                // 单条替换失败不影响其余项；替换器对不存在的字串即原样返回
            }
        }
        return cur;
    }
}
