#include <jni.h>
#include "string"


#include <unistd.h>

#include <linux/seccomp.h>
#include <linux/filter.h>
#include <sys/prctl.h>
#include <asm-generic/fcntl.h>
#include <fcntl.h>
#include <algorithm>
#include <ctime>

#include "sign_bypass.h"
#include "linux_syscall_support.h"
#include "zip_helper.h"
#include "md5.h"

#define PROT_READ      0x1
#define PROT_WRITE     0x2
#define PROT_EXEC      0x4
#define PROT_NONE      0x0

#define MAP_SHARED     0x01
#define MAP_PRIVATE    0x02

#ifndef MAP_FAILED
#define MAP_FAILED     ((void*) -1)
#endif
#define MAP_FIXED      0x10
#define MAP_ANONYMOUS  0x20

#ifndef FPA_EXPECTED_SIGN_CERT_SHA256
#define FPA_EXPECTED_SIGN_CERT_SHA256 ""
#endif

static std::string sha256Hex(JNIEnv *env, jbyteArray data) {
    jclass digestClass = env->FindClass("java/security/MessageDigest");
    if (digestClass == nullptr) {
        return {};
    }
    jmethodID getInstance = env->GetStaticMethodID(
            digestClass, "getInstance", "(Ljava/lang/String;)Ljava/security/MessageDigest;");
    if (getInstance == nullptr) {
        return {};
    }
    jstring algorithm = env->NewStringUTF("SHA-256");
    jobject digest = env->CallStaticObjectMethod(digestClass, getInstance, algorithm);
    env->DeleteLocalRef(algorithm);
    if (env->ExceptionCheck() || digest == nullptr) {
        env->ExceptionClear();
        return {};
    }
    jmethodID doDigest = env->GetMethodID(digestClass, "digest", "([B)[B");
    if (doDigest == nullptr) {
        return {};
    }
    auto digestBytes = (jbyteArray) env->CallObjectMethod(digest, doDigest, data);
    if (env->ExceptionCheck() || digestBytes == nullptr) {
        env->ExceptionClear();
        return {};
    }
    jsize length = env->GetArrayLength(digestBytes);
    jbyte *bytes = env->GetByteArrayElements(digestBytes, nullptr);
    static const char hexChars[] = "0123456789abcdef";
    std::string result;
    result.reserve(static_cast<size_t>(length) * 2);
    for (jsize i = 0; i < length; ++i) {
        auto value = static_cast<unsigned char>(bytes[i]);
        result.push_back(hexChars[value >> 4]);
        result.push_back(hexChars[value & 0x0f]);
    }
    env->ReleaseByteArrayElements(digestBytes, bytes, JNI_ABORT);
    return result;
}

__attribute__((visibility("hidden")))
__attribute__((visibility("hidden")))
std::string getCurrentCmdline() {
    std::string cmdline;
    char buf[1024]{};
    auto fd = open("/proc/self/cmdline", O_RDONLY);
    if (fd < 0) {
        return cmdline;
    }
    auto len = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (len > 0) {
        buf[len] = '\0';
        cmdline = std::string(buf);
    }
    return cmdline;
}

__attribute__((visibility("hidden")))
void crashWithSignatureVerifyCode() {
    struct sock_filter filter[] = {
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL),
    };

    struct sock_fprog prog = {
            .len = (unsigned short)(sizeof(filter)/sizeof(filter[0])),
            .filter = filter,
    };

    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
}


JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    JNIEnv *env;
    if (vm->GetEnv(reinterpret_cast<void **>(&env), JNI_VERSION_1_6) != JNI_OK) {
        return -1;
    }

    jclass hooker_clz = env->FindClass("fpa/core/NativeCalls");
    if (hooker_clz == nullptr) {
        return -1;
    }

    extern "C" jboolean Java_fpa_core_NativeCalls_nativeInstallExitGuard(JNIEnv*, jclass);
    jboolean (*jni_install_exit_guard)(JNIEnv*, jclass) =
            Java_fpa_core_NativeCalls_nativeInstallExitGuard;

    JNINativeMethod methods[] = {
            {"enable_io_redirect", "(Ljava/lang/String;Ljava/lang/String;)Z", reinterpret_cast<void*>(do_io_redirect)},
            {"enable_io_redirect_mix", "(Ljava/lang/String;Ljava/lang/String;)Z", reinterpret_cast<void*>(do_io_redirect_mix)},
            {"enable_io_redirect_dobby", "(Ljava/lang/String;Ljava/lang/String;)V", reinterpret_cast<void*>(do_io_redirect_dobby)},
            {"nativeInstallExitGuard", "()Z", reinterpret_cast<void*>(jni_install_exit_guard)},
    };
    if (env->RegisterNatives(hooker_clz, methods, sizeof(methods) / sizeof(methods[0])) < 0) {
        return -1;
    }
    return JNI_VERSION_1_6;
}
