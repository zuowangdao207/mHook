package fpa.core;

/**
 * FPA native 内核的 Java 入口（JNI 在 fpanative/src/main/cpp 里，库名 libfpacore.so）。
 *
 * 类名与包名必须保持 fpa/core/NativeCalls —— 原生侧 JNI_OnLoad 用 FindClass 找的就是这个名字，
 * 所以这个类不能被混淆、不能改包（consumer-rules 之外，别加进任何 rename 名单）。
 *
 * 三个方法的分工：
 *   enable_io_redirect       seccomp 用户态通知，拦 openat 把「补丁包自身 APK」改写成「原 APK」，
 *                            目标进程于是物理读到原包（原签名、原文件摘要），360 那类 native 校验直接失效。
 *   enable_io_redirect_dobby dobby inline hook __openat，同样效果但只对本进程生效，
 *                            作为 seccomp 装不上时的降级路径。
 *   enable_io_redirect_mix   seccomp + binder PM 重定向混合档（L3），本工程暂未启用。
 *
 * 注意：enable_io_redirect 有硬约束 —— source 路径长度必须 >= target，
 * 因为实现是直接 process_vm_writev 覆写远端 path 缓冲区，不能变长。
 */
public class NativeCalls {

    public static native boolean enable_io_redirect(String source, String target);

    public static native boolean enable_io_redirect_mix(String source, String target);

    public static native void enable_io_redirect_dobby(String source, String target);

    /**
     * 装上「退出拦截」：hook kill / tgkill / raise / abort / exit / _exit，
     * 拦下加固壳「检测到异常就 Process.killProcess(myPid()) / exit(0)」的自杀行为。
     * 表现上这类退出没有 Java 堆栈、进程直接消失（zygote 记 exited due to signal 9）。
     * 必须在 IO 重定向之前调用，越早越好。
     */
    public static native boolean nativeInstallExitGuard();
}