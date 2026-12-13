package cn.mhook.mhook.xposed.dump;

import de.robv.android.xposed.XposedBridge;
import java.io.File;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.List;
import net.lingala.zip4j.util.InternalZipConstants;
import org.apache.commons.io.FilenameUtils;
import org.apache.commons.io.IOUtils;

/* loaded from: /tmp/out219/classes.dex */
public class MethodActiveCaller {
    private static final String TAG = "ActiveCall";

    public static long run(ClassLoader classLoader, List<String> list, int i, long j) {
        return run(classLoader, list, i, j, null);
    }

    public static long run(ClassLoader classLoader, List<String> list, int i, long j, File file) {
        Class<?> cls;
        if (classLoader == null || list == null || list.isEmpty()) {
            return j;
        }
        long jCurrentTimeMillis = System.currentTimeMillis() + i;
        long j2 = j >= 0 ? j : 0L;
        int size = list.size();
        int i2 = 0;
        int iInvokeCallables = 0;
        while (j2 < size && System.currentTimeMillis() <= jCurrentTimeMillis) {
            String str = list.get((int) j2);
            j2++;
            String strDescToName = descToName(str);
            if (strDescToName != null && !skipPkg(strDescToName)) {
                Class<?> loaded;
                try {
                    loaded = Class.forName(strDescToName, true, classLoader);
                } catch (Throwable unused) {
                    loaded = null;
                }
                if (loaded != null && !loaded.isInterface()) {
                    cls = loaded;
                    i2++;
                    iInvokeCallables += invokeCallables(cls, newInstanceSafe(cls));
                    if (file != null && (i2 & 7) == 0) {
                        try {
                            CodeItemBackfiller.backfillDir(file, classLoader);
                        } catch (Throwable unused2) {
                        }
                    }
                    try {
                        Thread.sleep(1L);
                    } catch (Throwable unused3) {
                    }
                }
            }
        }
        if (file != null) {
            try {
                CodeItemBackfiller.backfillDir(file, classLoader);
            } catch (Throwable unused4) {
            }
        }
        if (i2 > 0) {
            try {
                XposedBridge.log("MethodActiveCaller idx=" + j + "->" + j2 + InternalZipConstants.ZIP_FILE_SEPARATOR + size + " classes=" + i2 + " invoked=" + iInvokeCallables);
            } catch (Throwable unused5) {
            }
        }
        return j2;
    }

    private static Object newInstanceSafe(Class<?> cls) {
        try {
            Constructor<?> declaredConstructor = cls.getDeclaredConstructor(new Class[0]);
            declaredConstructor.setAccessible(true);
            return declaredConstructor.newInstance(new Object[0]);
        } catch (Throwable unused) {
            try {
                Class<?> cls2 = Class.forName("sun.misc.Unsafe");
                Field declaredField = cls2.getDeclaredField("theUnsafe");
                declaredField.setAccessible(true);
                return cls2.getMethod("allocateInstance", Class.class).invoke(declaredField.get(null), cls);
            } catch (Throwable unused2) {
                return null;
            }
        }
    }

    private static int invokeCallables(Class<?> cls, Object obj) {
        int i;
        boolean zIsStatic;
        try {
            i = 0;
            for (Constructor<?> constructor : cls.getDeclaredConstructors()) {
                try {
                    try {
                        constructor.setAccessible(true);
                        constructor.newInstance(genArgs(constructor.getParameterTypes()));
                        i++;
                    } catch (Throwable unused) {
                    }
                } catch (Throwable unused2) {
                }
            }
        } catch (Throwable unused3) {
            i = 0;
        }
        try {
            for (Method method : cls.getDeclaredMethods()) {
                if (!method.isBridge() && !method.isSynthetic()) {
                    int modifiers = method.getModifiers();
                    if (!Modifier.isAbstract(modifiers) && !Modifier.isNative(modifiers) && ((zIsStatic = Modifier.isStatic(modifiers)) || obj != null)) {
                        try {
                            method.setAccessible(true);
                            method.invoke(zIsStatic ? null : obj, genArgs(method.getParameterTypes()));
                            i++;
                        } catch (Throwable unused4) {
                        }
                    }
                }
            }
        } catch (Throwable unused5) {
        }
        return i;
    }

    private static Object[] genArgs(Class<?>[] clsArr) {
        if (clsArr == null || clsArr.length == 0) {
            return new Object[0];
        }
        Object[] objArr = new Object[clsArr.length];
        for (int i = 0; i < clsArr.length; i++) {
            Class<?> cls = clsArr[i];
            if (!cls.isPrimitive()) {
                objArr[i] = null;
            } else if (cls == Boolean.TYPE) {
                objArr[i] = Boolean.FALSE;
            } else if (cls == Character.TYPE) {
                objArr[i] = (char) 0;
            } else if (cls == Byte.TYPE) {
                objArr[i] = (byte) 0;
            } else if (cls == Short.TYPE) {
                objArr[i] = (short) 0;
            } else if (cls == Integer.TYPE) {
                objArr[i] = 0;
            } else if (cls == Long.TYPE) {
                objArr[i] = 0L;
            } else if (cls == Float.TYPE) {
                objArr[i] = Float.valueOf(0.0f);
            } else if (cls == Double.TYPE) {
                objArr[i] = Double.valueOf(0.0d);
            } else {
                objArr[i] = null;
            }
        }
        return objArr;
    }

    private static boolean skipPkg(String str) {
        return str.startsWith("java.") || str.startsWith("javax.") || str.startsWith("android.") || str.startsWith("com.android.") || str.startsWith("dalvik.") || str.startsWith("sun.") || str.startsWith("org.apache.") || str.startsWith("kotlin.") || str.startsWith("kotlinx.") || str.startsWith("androidx.core.") || str.startsWith("okhttp3.") || str.startsWith("okio.") || str.startsWith("com.google.");
    }

    private static String descToName(String str) {
        if (str == null || str.length() < 3) {
            return null;
        }
        return (str.startsWith("L") && str.endsWith(";")) ? str.substring(1, str.length() - 1).replace(IOUtils.DIR_SEPARATOR_UNIX, FilenameUtils.EXTENSION_SEPARATOR) : str;
    }
}
