package cn.mhook.mhook.xposed;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.text.TextUtils;
import android.util.Base64;
import com.reandroid.arsc.value.ResTableEntry;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import java.io.File;
import java.lang.reflect.Field;

/* loaded from: /tmp/out219/classes.dex */
public class SignBypass {
    private static final int GET_SIGNATURES = 64;
    private static final long GET_SIGNING_CERTIFICATES = 134217728;
    private static volatile Signature fakeSig;
    private static volatile boolean inited;

    public static void init() {
        if (inited) {
            return;
        }
        int i = 1;
        inited = true;
        try {
            int i2 = Config.getInt("signBypassLevel", 3);
            if (i2 >= 1) {
                i = i2;
            }
            if (i > 4) {
                i = 4;
            }
            log("签名强度检测", "已启用，级别 Lv." + i, "");
            installHooks(i);
        } catch (Throwable th) {
            log("签名强度检测", "初始化失败：" + th, "");
        }
    }

    private static void installHooks(int i) {
        hookGetPackageInfo(i);
        if (i >= 2) {
            hookGetPackageArchiveInfo();
        }
        if (i >= 3) {
            hookSigningInfo();
            hookInstaller();
        }
        if (i >= 4) {
            hookSignatureConsistency();
        }
    }

    private static void hookGetPackageInfo(final int i) {
        final String str = cn.mhook.mhook.xposed.utils.H.pkg;
        XC_MethodHook xC_MethodHook = new XC_MethodHook() { // from class: cn.mhook.mhook.xposed.SignBypass.1
            protected void afterHookedMethod(XC_MethodHook.MethodHookParam methodHookParam) throws Throwable {
                Signature signatureEnsureFakeSig = SignBypass.ensureFakeSig();
                if (signatureEnsureFakeSig == null) {
                    return;
                }
                Object result = methodHookParam.getResult();
                if (result instanceof PackageInfo) {
                    String strArgString = SignBypass.argString(methodHookParam.args[0]);
                    if (TextUtils.isEmpty(strArgString)) {
                        return;
                    }
                    if (i != 1 || strArgString.equals(str)) {
                        PackageInfo packageInfo = (PackageInfo) result;
                        if (methodHookParam.args.length <= 1 || !SignBypass.hasFlag(methodHookParam.args[1], 64L)) {
                            return;
                        }
                        packageInfo.signatures = new Signature[]{signatureEnsureFakeSig};
                    }
                }
            }
        };
        try {
            XposedBridge.hookAllMethods(XposedHelpers.findClass("android.app.ApplicationPackageManager", (ClassLoader) null), "getPackageInfo", xC_MethodHook);
        } catch (Throwable unused) {
        }
        try {
            XposedBridge.hookAllMethods(PackageManager.class, "getPackageInfo", xC_MethodHook);
        } catch (Throwable unused2) {
        }
    }

    private static void hookGetPackageArchiveInfo() {
        try {
            XposedBridge.hookAllMethods(XposedHelpers.findClass("android.app.ApplicationPackageManager", (ClassLoader) null), "getPackageArchiveInfo", new XC_MethodHook() { // from class: cn.mhook.mhook.xposed.SignBypass.2
                protected void afterHookedMethod(XC_MethodHook.MethodHookParam methodHookParam) throws Throwable {
                    Signature signatureEnsureFakeSig = SignBypass.ensureFakeSig();
                    if (signatureEnsureFakeSig == null) {
                        return;
                    }
                    Object result = methodHookParam.getResult();
                    if (result instanceof PackageInfo) {
                        String strArgString = SignBypass.argString(methodHookParam.args[0]);
                        if (TextUtils.isEmpty(strArgString)) {
                            return;
                        }
                        String str = (cn.mhook.mhook.xposed.utils.H.loadPackageParam == null || cn.mhook.mhook.xposed.utils.H.loadPackageParam.appInfo == null) ? null : cn.mhook.mhook.xposed.utils.H.loadPackageParam.appInfo.sourceDir;
                        if (str == null || !new File(strArgString).getAbsolutePath().equals(new File(str).getAbsolutePath())) {
                            return;
                        }
                        PackageInfo packageInfo = (PackageInfo) result;
                        if (methodHookParam.args.length <= 1 || !SignBypass.hasFlag(methodHookParam.args[1], 64L)) {
                            return;
                        }
                        packageInfo.signatures = new Signature[]{signatureEnsureFakeSig};
                    }
                }
            });
        } catch (Throwable unused) {
        }
    }

    private static void hookSigningInfo() {
        XC_MethodHook xC_MethodHook = new XC_MethodHook() { // from class: cn.mhook.mhook.xposed.SignBypass.3
            protected void afterHookedMethod(XC_MethodHook.MethodHookParam methodHookParam) throws Throwable {
                Signature signatureEnsureFakeSig = SignBypass.ensureFakeSig();
                if (signatureEnsureFakeSig == null) {
                    return;
                }
                if ("getApkContentsSigners".equals(methodHookParam.method.getName()) || "getSigningCertificateHistory".equals(methodHookParam.method.getName())) {
                    methodHookParam.setResult(new Signature[]{signatureEnsureFakeSig});
                }
            }
        };
        try {
            XposedBridge.hookAllMethods(SigningInfo.class, "getApkContentsSigners", xC_MethodHook);
            XposedBridge.hookAllMethods(SigningInfo.class, "getSigningCertificateHistory", xC_MethodHook);
        } catch (Throwable unused) {
        }
    }

    private static void hookInstaller() {
        try {
            XposedBridge.hookAllMethods(XposedHelpers.findClass("android.app.ApplicationPackageManager", (ClassLoader) null), "getInstallerPackageName", new XC_MethodHook() { // from class: cn.mhook.mhook.xposed.SignBypass.4
                protected void beforeHookedMethod(XC_MethodHook.MethodHookParam methodHookParam) throws Throwable {
                    String strArgString = SignBypass.argString(methodHookParam.args[0]);
                    if (!TextUtils.isEmpty(strArgString) && strArgString.equals(cn.mhook.mhook.xposed.utils.H.pkg)) {
                        methodHookParam.setResult("");
                    }
                }
            });
        } catch (Throwable unused) {
        }
    }

    private static void hookSignatureConsistency() {
        try {
            XposedBridge.hookAllMethods(Signature.class, "equals", new XC_MethodHook() { // from class: cn.mhook.mhook.xposed.SignBypass.5
                protected void afterHookedMethod(XC_MethodHook.MethodHookParam methodHookParam) throws Throwable {
                    Object result = methodHookParam.getResult();
                    if (!(result instanceof Boolean) || ((Boolean) result).booleanValue() || SignBypass.fakeSig == null) {
                        return;
                    }
                    Object obj = methodHookParam.args[0];
                    if ((obj instanceof Signature) && SignBypass.fakeSig.equals(obj)) {
                        methodHookParam.setResult(true);
                    }
                }
            });
        } catch (Throwable unused) {
        }
    }

    /* JADX INFO: Access modifiers changed from: private */
    public static Signature ensureFakeSig() {
        if (fakeSig != null) {
            return fakeSig;
        }
        synchronized (SignBypass.class) {
            if (fakeSig != null) {
                return fakeSig;
            }
            fakeSig = buildFakeSig();
            return fakeSig;
        }
    }

    private static Signature buildFakeSig() {
        try {
            String string = Config.getString("signBypassSig", "");
            if (!TextUtils.isEmpty(string)) {
                byte[] bArrDecodeSig = decodeSig(string);
                if (bArrDecodeSig != null && bArrDecodeSig.length > 0) {
                    Signature signature = new Signature(bArrDecodeSig);
                    log("签名强度检测", "使用配置的正版签名", hex(bArrDecodeSig));
                    return signature;
                }
                log("签名强度检测", "正版签名格式无法解析", string);
            }
            String string2 = Config.getString("signBypassApk", "");
            if (!TextUtils.isEmpty(string2)) {
                Context context = cn.mhook.mhook.xposed.utils.H.context != null ? cn.mhook.mhook.xposed.utils.H.context : cn.mhook.mhook.xposed.utils.H.aContext;
                if (context != null && new File(string2).exists()) {
                    try {
                        PackageInfo packageArchiveInfo = context.getPackageManager().getPackageArchiveInfo(string2, 64);
                        if (packageArchiveInfo != null && packageArchiveInfo.signatures != null && packageArchiveInfo.signatures.length > 0) {
                            Signature signature2 = packageArchiveInfo.signatures[0];
                            log("签名强度检测", "已从原APK提取签名", hex(signature2.toByteArray()));
                            return signature2;
                        }
                    } catch (Throwable th) {
                        log("签名强度检测", "提取原APK签名失败：" + th, "");
                    }
                }
            }
            log("签名强度检测", "未配置正版签名(signBypassSig/signBypassApk)，签名强度检测无效", "");
            return null;
        } catch (Throwable th2) {
            log("签名强度检测", "构建签名异常：" + th2, "");
            return null;
        }
    }

    private static byte[] decodeSig(String str) {
        byte[] bArr = null;
        try {
            if (str.matches("(?i)[0-9a-f]{2,}")) {
                int length = str.length();
                bArr = new byte[length / 2];
                int i = 0;
                while (i < length) {
                    int i2 = i + 2;
                    bArr[i / 2] = (byte) Integer.parseInt(str.substring(i, i2), 16);
                    i = i2;
                }
                return bArr;
            }
        } catch (Throwable unused) {
        }
        try {
            return Base64.decode(str, 0);
        } catch (Throwable unused2) {
            return bArr;
        }
    }

    /* JADX INFO: Access modifiers changed from: private */
    public static boolean hasFlag(Object obj, long j) {
        if (obj instanceof Integer) {
            return (((Integer) obj).longValue() & j) != 0;
        }
        if (obj instanceof Long) {
            return (((Long) obj).longValue() & j) != 0;
        }
        for (Field field : obj.getClass().getDeclaredFields()) {
            if (ResTableEntry.NAME_value.equals(field.getName())) {
                field.setAccessible(true);
                Object obj2;
                try {
                    obj2 = field.get(obj);
                } catch (Throwable unused3) {
                    return false;
                }
                if (obj2 instanceof Long) {
                    return (((Long) obj2).longValue() & j) != 0;
                }
                if (obj2 instanceof Integer) {
                    return (((Integer) obj2).longValue() & j) != 0;
                }
            }
        }
        return false;
    }

    /* JADX INFO: Access modifiers changed from: private */
    public static String argString(Object obj) {
        if (obj == null) {
            return null;
        }
        return String.valueOf(obj);
    }

    private static String hex(byte[] bArr) {
        if (bArr == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(bArr.length * 2);
        for (byte b2 : bArr) {
            sb.append(String.format("%02X", Byte.valueOf(b2)));
        }
        return sb.length() > 64 ? sb.substring(0, 64) + "…" : sb.toString();
    }

    private static void log(String str, Object obj, Object obj2) {
        try {
            cn.mhook.mhook.xposed.utils.H.p(cn.mhook.mhook.xposed.utils.H.msg(str, obj, obj2));
        } catch (Throwable unused) {
        }
    }
}
