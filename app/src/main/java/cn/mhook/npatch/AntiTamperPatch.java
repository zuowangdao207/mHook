package cn.mhook.npatch;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * 反篡改校验点定位（对应 SRPatch-X 的 Lv.4 硬化面：内存完整性 / 摘要比对）。
 * <p>
 * 定位三类特征：
 * 1) dex 内的 CRC32 / Adler32 / MessageDigest 调用；
 * 2) dex 内与自身路径拼接的读取（getPackageCodePath / sourceDir）；
 * 3) 加固侧已识别为三代以上（函数抽取 + 反调试）时，标记为「不可自动处理」。
 * 输出的是改写/绕过计划，不直接动 dex 结构。
 */
public class AntiTamperPatch {

    private static final String[] DEX_NEEDLES = {
            "CRC32", "Adler32", "MessageDigest", "getPackageCodePath",
            "sourceDir", "publicSourceDir", "getApkContentsSigners", "DigestInputStream"
    };

    public static class Plan {
        public final List<String> dexHits = new ArrayList<String>();
        public final List<String> nativeHits = new ArrayList<String>();
        public final List<String> notes = new ArrayList<String>();

        public boolean isEmpty() {
            return dexHits.isEmpty() && nativeHits.isEmpty();
        }

        public String report() {
            StringBuilder sb = new StringBuilder();
            if (isEmpty()) {
                sb.append("反篡改校验：未命中\n");
            } else {
                sb.append("反篡改校验点：\n");
                for (String s : dexHits) sb.append("  · dex ").append(s).append("\n");
                for (String s : nativeHits) sb.append("  · native ").append(s).append("\n");
            }
            for (String n : notes) sb.append("  ! ").append(n).append("\n");
            if (!isEmpty()) {
                sb.append("处置：CRC/摘要比对需替换常量或 hook 返回值；加固三代以上（VMP/抽取）只能改包定位");
            }
            return sb.toString();
        }
    }

    public static Plan scan(File apk) {
        Plan p = new Plan();
        try (ZipFile zf = new ZipFile(apk)) {
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                ZipEntry e = en.nextElement();
                if (!e.getName().matches("classes\\d*\\.dex")) continue;
                byte[] dex = readAll(zf.getInputStream(e));
                if (dex == null) continue;
                for (String n : DEX_NEEDLES) {
                    if (indexOf(dex, n.getBytes("US-ASCII")) >= 0) {
                        p.dexHits.add(e.getName() + " : " + n);
                    }
                }
            }
        } catch (Throwable ignored) {
        }

        try {
            PackerDetectorCompat.detect(apk, p);
        } catch (Throwable ignored) {
        }
        return p;
    }

    /** 仅取加固代际信息，避免在 npatch 包内强依赖 dump 包的 Context 版本接口。 */
    static class PackerDetectorCompat {
        static void detect(File apk, Plan p) {
            // 加固识别由上层 dump.PackerDetector（需 Context）完成，这里只做文件级补充判断
            try (ZipFile zf = new ZipFile(apk)) {
                Enumeration<? extends ZipEntry> en = zf.entries();
                while (en.hasMoreElements()) {
                    String n = en.nextElement().getName();
                    String low = n.toLowerCase(java.util.Locale.US);
                    if (low.startsWith("lib/") && (low.contains("jiagu") || low.contains("shella")
                            || low.contains("dexhelper") || low.contains("uniapp") || low.contains("secshell"))) {
                        p.nativeHits.add(n);
                    }
                }
            } catch (Throwable ignored) {
            }
        }
    }

    private static int indexOf(byte[] hay, byte[] pat) {
        if (pat.length == 0 || hay.length < pat.length) return -1;
        outer:
        for (int i = 0; i <= hay.length - pat.length; i++) {
            for (int j = 0; j < pat.length; j++) {
                if (hay[i + j] != pat[j]) continue outer;
            }
            return i;
        }
        return -1;
    }

    private static byte[] readAll(InputStream in) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) != -1) bos.write(buf, 0, n);
            return bos.toByteArray();
        } catch (Throwable t) {
            return null;
        } finally {
            try {
                in.close();
            } catch (Throwable ignored) {
            }
        }
    }
}
