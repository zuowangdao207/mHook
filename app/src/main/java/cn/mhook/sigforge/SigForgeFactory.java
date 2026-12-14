package cn.mhook.sigforge;

import android.app.AppComponentFactory;
import android.app.Application;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.ContentProvider;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.util.Log;

import java.lang.reflect.Method;

/**
 * 注入目标 APK 的早期入口（manifest 的 android:appComponentFactory）。
 *
 * 为什么不是 Provider：
 *   ActivityThread.handleBindApplication 的顺序是
 *     makeApplication → app.attachBaseContext(base) → installContentProviders(Provider.onCreate)
 *     → Application.onCreate
 *   360 的壳把自己的 Application 换成了 StubApp，签名/APK 摘要校验放在 StubApp.attachBaseContext 里，
 *   Provider 的 onCreate 在它之后 → 我们装 hook 时它已经校验完并且杀了进程。这就是上一版闪退的原因。
 *
 *   AppComponentFactory 的 instantiateApplication 在 app.attach() 之前执行，
 *   静态块更是"类被加载就执行"，是应用侧能拿到的最早时机（和 FPA 的 fpa.AppEntry 同一个位置）。
 *
 * 本类只做三件事，不接管 Application：
 *   1. 静态块里 SigForge.installEarly()：解原包 + 解 so + System.load + seccomp IO 重定向 + PM Creator 代理
 *   2. 构造时反射加载原 appComponentFactory（目标包可能有 androidx 的 CoreComponentFactory），
 *      之后所有 instantiateXxx 一律先委托给原 factory，失败才回退 super
 *   3. 全程不吞业务异常，只保证自己出错时不影响应用启动
 */
public class SigForgeFactory extends AppComponentFactory {

    private static final String TAG = "SigForgeFactory";

    static {
        try {
            SigForge.installEarly();
        } catch (Throwable t) {
            Log.e(TAG, "installEarly 失败: " + t);
        }
    }

    private Object mOrig;

    public SigForgeFactory() {
        super();
        String name = SigForge.origFactoryName();
        if (name != null && !name.isEmpty()) {
            try {
                Class<?> c = Class.forName(name, true, SigForgeFactory.class.getClassLoader());
                mOrig = c.newInstance();
                Log.i(TAG, "原 factory 已接管: " + name);
            } catch (Throwable t) {
                Log.w(TAG, "原 factory 加载失败 " + name + ": " + t);
            }
        }
    }

    @Override
    public ClassLoader instantiateClassLoader(ClassLoader cl, ApplicationInfo aInfo) {
        Object r = call("instantiateClassLoader",
                new Class[]{ClassLoader.class, ApplicationInfo.class},
                new Object[]{cl, aInfo});
        return r instanceof ClassLoader ? (ClassLoader) r : super.instantiateClassLoader(cl, aInfo);
    }

    @Override
    public Application instantiateApplication(ClassLoader cl, String className) throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        Object r = call("instantiateApplication",
                new Class[]{ClassLoader.class, String.class},
                new Object[]{cl, className});
        if (r instanceof Application) return (Application) r;
        return super.instantiateApplication(cl, className);
    }

    @Override
    public android.app.Activity instantiateActivity(ClassLoader cl, String className, Intent intent) throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        Object r = call("instantiateActivity",
                new Class[]{ClassLoader.class, String.class, Intent.class},
                new Object[]{cl, className, intent});
        if (r instanceof android.app.Activity) return (android.app.Activity) r;
        return super.instantiateActivity(cl, className, intent);
    }

    @Override
    public BroadcastReceiver instantiateReceiver(ClassLoader cl, String className, Intent intent) throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        Object r = call("instantiateReceiver",
                new Class[]{ClassLoader.class, String.class, Intent.class},
                new Object[]{cl, className, intent});
        if (r instanceof BroadcastReceiver) return (BroadcastReceiver) r;
        return super.instantiateReceiver(cl, className, intent);
    }

    @Override
    public Service instantiateService(ClassLoader cl, String className, Intent intent) throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        Object r = call("instantiateService",
                new Class[]{ClassLoader.class, String.class, Intent.class},
                new Object[]{cl, className, intent});
        if (r instanceof Service) return (Service) r;
        return super.instantiateService(cl, className, intent);
    }

    @Override
    public ContentProvider instantiateProvider(ClassLoader cl, String className) throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        Object r = call("instantiateProvider",
                new Class[]{ClassLoader.class, String.class},
                new Object[]{cl, className});
        if (r instanceof ContentProvider) return (ContentProvider) r;
        return super.instantiateProvider(cl, className);
    }

    private Object call(String method, Class<?>[] types, Object[] args) {
        if (mOrig == null) return null;
        try {
            Method m = mOrig.getClass().getMethod(method, types);
            m.setAccessible(true);
            return m.invoke(mOrig, args);
        } catch (Throwable t) {
            return null;
        }
    }
}