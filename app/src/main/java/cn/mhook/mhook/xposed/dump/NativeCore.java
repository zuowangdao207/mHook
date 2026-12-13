package cn.mhook.mhook.xposed.dump;

/**
 * Native 层辅助类的占位实现。
 * 原 native_mhook/ 模块未随源码发布，这里提供纯 Java 安全降级：
 * 线程改名仅记录意图，不做真正 native 调用（ThreadHider 调用处有 try/catch 兜底）。
 */
public final class NativeCore {

    private NativeCore() {
    }

    public static void setThreadName(int tid, String name) {
        // native 库不可用时的安全降级：直接忽略
    }
}
