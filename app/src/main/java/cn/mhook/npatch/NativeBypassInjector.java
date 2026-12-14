package cn.mhook.npatch;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.Enumeration;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * 把签名绕过配置注入重打包 APK（对应 NPatch 的 SigBypass，patch-loader 侧从 assets 读原签名）。
 * <p>
 * 写入 assets/mhook/sigbypass.cfg：
 * <pre>
 * package=目标包名
 * sig_hex=正版签名 DER 的 hex
 * level=1..4
 * </pre>
 * 已存在同名条目时先剔除再写，保证配置唯一。
 */
public class NativeBypassInjector {

    public static final String CFG_PATH = "assets/mhook/sigbypass.cfg";

    public static File inject(File apk, String pkg, String sigHex, int level, File out) throws Exception {
        StringBuilder cfg = new StringBuilder();
        cfg.append("package=").append(pkg == null ? "" : pkg).append('\n');
        cfg.append("sig_hex=").append(sigHex == null ? "" : sigHex).append('\n');
        cfg.append("level=").append(level).append('\n');
        byte[] cfgBytes = cfg.toString().getBytes("UTF-8");
        return rewrite(apk, out, CFG_PATH, cfgBytes);
    }

    /** 通用 zip 重写：剔除 replacePath，追加新条目。 */
    public static File rewrite(File apk, File out, String addPath, byte[] addData) throws Exception {
        ZipFile zf = new ZipFile(apk);
        ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(out));
        try {
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (addPath != null && addPath.equals(e.getName())) continue;
                byte[] data = readAll(zf.getInputStream(e));
                ZipEntry ne = new ZipEntry(e.getName());
                ne.setTime(e.getTime());
                zos.putNextEntry(ne);
                zos.write(data);
                zos.closeEntry();
            }
            if (addPath != null) {
                ZipEntry ne = new ZipEntry(addPath);
                zos.putNextEntry(ne);
                zos.write(addData);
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

    static byte[] readAll(InputStream in) throws Exception {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
            return bos.toByteArray();
        } finally {
            try {
                in.close();
            } catch (Throwable ignored) {
            }
        }
    }

    static byte[] readFile(File f) throws Exception {
        return readAll(new FileInputStream(f));
    }
}
