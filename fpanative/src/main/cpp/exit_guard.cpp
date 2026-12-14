// 退出拦截：加固壳（360/爱加密/梆梆等）在检测到 signature/APK 摘要不符时，
// 最常见的手法不是抛异常，而是 Process.killProcess(myPid()) / exit(0) / abort() / raise(SIGABRT)，
// 表现就是「无 Java 堆栈、进程直接没了」。这里用 dobby inline hook 把这几条自杀路径掐掉。
//
// 拦截上限：连续拦截 32 次后放行，避免壳在 loop 里反复调 exit 把进程钉死在一个坏状态。

#include <jni.h>
#include <unistd.h>
#include <signal.h>
#include <dlfcn.h>
#include <stdlib.h>
#include <atomic>
#include <android/log.h>
#include "dobby.h"

#define TAG_EXIT "MHK_EXIT"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,  TAG_EXIT, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG_EXIT, __VA_ARGS__)

static int  (*orig_kill)(pid_t, int)              = nullptr;
static int  (*orig_tgkill)(pid_t, pid_t, int)     = nullptr;
static int  (*orig_raise)(int)                    = nullptr;
static void (*orig_abort)(void)                   = nullptr;
static void (*orig_exit)(int)                     = nullptr;
static void (*orig__exit)(int)                    = nullptr;

static std::atomic<bool> g_on{false};
static std::atomic<int>  g_blocked{0};
static const int MAX_BLOCK = 32;

// 只拦「自己杀自己」这一类致命信号；真实崩溃（SIGSEGV/SIGBUS）放行，留着堆栈
static bool self_fatal(pid_t pid, int sig) {
    if (sig != SIGKILL && sig != SIGABRT && sig != SIGTERM) return false;
    pid_t me = getpid();
    return pid == me || pid == -me || pid == 0;
}

static bool allow() {
    if (!g_on.load()) return true;
    int n = g_blocked.fetch_add(1);
    if (n >= MAX_BLOCK) {
        LOGE("拦截已达上限 %d，放行", MAX_BLOCK);
        return true;
    }
    return false;
}

static int my_kill(pid_t pid, int sig) {
    if (self_fatal(pid, sig) && !allow()) {
        LOGE("拦截 kill(pid=%d,sig=%d)，阻止进程退出", (int) pid, sig);
        return 0;
    }
    return orig_kill(pid, sig);
}

static int my_tgkill(pid_t tgid, pid_t tid, int sig) {
    if (tgid == getpid() && (sig == SIGKILL || sig == SIGABRT || sig == SIGTERM) && !allow()) {
        LOGE("拦截 tgkill(tgid=%d,sig=%d)", (int) tgid, sig);
        return 0;
    }
    return orig_tgkill(tgid, tid, sig);
}

static int my_raise(int sig) {
    if ((sig == SIGKILL || sig == SIGABRT || sig == SIGTERM) && !allow()) {
        LOGE("拦截 raise(sig=%d)", sig);
        return 0;
    }
    return orig_raise(sig);
}

static void my_abort(void) {
    if (!allow()) {
        LOGE("拦截 abort()");
        return;
    }
    orig_abort();
}

static void my_exit(int status) {
    if (!allow()) {
        LOGE("拦截 exit(%d)", status);
        return;
    }
    orig_exit(status);
}

static void my__exit(int status) {
    if (!allow()) {
        LOGE("拦截 _exit(%d)", status);
        return;
    }
    orig__exit(status);
}

static void hook_one(const char *name, void *repl, void **orig) {
    void *addr = dlsym(RTLD_DEFAULT, name);
    if (addr == nullptr) {
        LOGI("dlsym %s 失败，跳过", name);
        return;
    }
    int r = DobbyHook(addr, repl, orig);
    LOGI("hook %s @%p -> %d", name, addr, r);
}

extern "C" bool install_exit_guard() {
    if (g_on.load()) return true;
    hook_one("kill",   (void *) my_kill,   (void **) &orig_kill);
    hook_one("tgkill", (void *) my_tgkill, (void **) &orig_tgkill);
    hook_one("raise",  (void *) my_raise,  (void **) &orig_raise);
    hook_one("abort",  (void *) my_abort,  (void **) &orig_abort);
    hook_one("exit",   (void *) my_exit,   (void **) &orig_exit);
    hook_one("_exit",  (void *) my__exit,  (void **) &orig__exit);
    g_on.store(true);
    LOGE("exit guard 已启用（kill/tgkill/raise/abort/exit/_exit）");
    return true;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_fpa_core_NativeCalls_nativeInstallExitGuard(JNIEnv *, jclass) {
    return install_exit_guard() ? JNI_TRUE : JNI_FALSE;
}
