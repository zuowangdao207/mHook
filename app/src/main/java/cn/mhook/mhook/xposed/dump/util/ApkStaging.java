package cn.mhook.mhook.xposed.dump.util;

import android.content.Context;
import android.net.Uri;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.security.MessageDigest;

/**
 * 把 content:// / file:// 选中的 APK 落到私有 cache 的真实文件路径。
 * ZipFile / RandomAccessFile 都要真实路径，这里统一做一次拷贝并按内容摘要缓存。
 */
public class ApkStaging {

    public static File stage(Context ctx, Uri uri) throws Exception {
        if (uri == null) throw new IllegalArgumentException("uri == null");
        File dir = new File(ctx.getCacheDir(), "apkstage");
        if (!dir.exists()) dir.mkdirs();

        if ("file".equals(uri.getScheme())) {
            File f = new File(uri.getPath());
            if (f.isFile()) return f;
        }

        File tmp = File.createTempFile("in_", ".apk", dir);
        try (InputStream is = ctx.getContentResolver().openInputStream(uri);
             FileOutputStream fos = new FileOutputStream(tmp)) {
            if (is == null) throw new IllegalIOException("openInputStream 返回 null");
            byte[] buf = new byte[65536];
            int n;
            while ((n = is.read(buf)) != -1) fos.write(buf, 0, n);
        }
        String name = queryName(ctx, uri);
        File dst = new File(dir, digest(tmp) + "_" + (name == null ? "apk" : name));
        if (dst.exists() && dst.length() == tmp.length()) {
            tmp.delete();
            return dst;
        }
        if (dst.exists()) dst.delete();
        if (!tmp.renameTo(dst)) {
            // rename 失败（跨分区/权限）：保留 tmp 直接返回
            return tmp;
        }
        return dst;
    }

    public static String queryName(Context ctx, Uri uri) {
        try {
            android.database.Cursor c = ctx.getContentResolver().query(uri, null, null, null, null);
            if (c != null) {
                try {
                    int idx = c.getColumnIndex(android.provider.OpenableColumns.DISPLAY_NAME);
                    if (idx >= 0 && c.moveToFirst()) {
                        String s = c.getString(idx);
                        if (s != null && s.length() > 0) return s;
                    }
                } finally {
                    c.close();
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static String digest(File f) {
        try {
            MessageDigest md = MessageDigest.getInstance("MD5");
            try (InputStream in = new java.io.FileInputStream(f)) {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) != -1) md.update(buf, 0, n);
            }
            byte[] d = md.digest();
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < 6; i++) sb.append(String.format("%02x", d[i] & 0xFF));
            return sb.toString();
        } catch (Throwable t) {
            return "u" + System.currentTimeMillis();
        }
    }

    private static class IllegalIOException extends Exception {
        IllegalIOException(String m) {
            super(m);
        }
    }
}
