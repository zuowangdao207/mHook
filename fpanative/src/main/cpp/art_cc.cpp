//
// Created by Hicore on 2025/8/3.
//

#include "jni.h"
#include "elfutils/elf_util.h"
#include "elfutils/logging.hpp"
#include <array>

static std::unique_ptr<const SandHook::ElfImg> &getArt(bool release){
    static std::unique_ptr<const SandHook::ElfImg> kArtImg = nullptr;
    if (release) {
        kArtImg.reset();
    } else if (!kArtImg) {
        kArtImg = std::make_unique<SandHook::ElfImg>("libart.so");
    }
    return kArtImg;
}
class Runtime {
public:
    enum class RuntimeDebugState {
        // This doesn't support any debug features / method tracing. This is the expected state
        // usually.
        kNonJavaDebuggable,
        // This supports method tracing and a restricted set of debug features (for ex: redefinition
        // isn't supported). We transition to this state when method tracing has started or when the
        // debugger was attached and transition back to NonDebuggable once the tracing has stopped /
        // the debugger agent has detached..
        kJavaDebuggable,
        // The runtime was started as a debuggable runtime. This allows us to support the extended
        // set
        // of debug features (for ex: redefinition). We never transition out of this state.
        kJavaDebuggableAtInit
    };
};
void set_vmdebug_state_1(bool isSet){
    uintptr_t *ptr_runtime_instance = (uintptr_t *) getArt(false)->getSymbAddress("_ZN3art7Runtime9instance_E");
    auto ptr_set_java_debuggable_state = getArt(false) ->getSymbAddress("_ZN3art7Runtime20SetRuntimeDebugStateENS0_17RuntimeDebugStateE");
    getArt(true);
    if (ptr_runtime_instance == nullptr){
        LOGE("ptr_runtime_instance1 is nullptr");
        return;
    }

    if (ptr_set_java_debuggable_state == nullptr){
        LOGE("ptr_set_java_debuggable_state is nullptr");
        return;
    }

    std::array<uint8_t, 4096> code;
    code.fill(uint8_t{0});
    auto *const fake_runtime = reinterpret_cast<Runtime *>(code.data());
    void (*set_java_debuggable_state)(Runtime *, Runtime::RuntimeDebugState) = reinterpret_cast<void (*)(Runtime *, Runtime::RuntimeDebugState)>(ptr_set_java_debuggable_state);

    set_java_debuggable_state(fake_runtime, Runtime::RuntimeDebugState::kJavaDebuggable);
    size_t debug_state_offset = 0U;
    for (size_t i = 0; i < 4096; ++i) {
        if (*reinterpret_cast<Runtime::RuntimeDebugState *>(
                reinterpret_cast<uintptr_t>(fake_runtime) + i) ==
            Runtime::RuntimeDebugState::kJavaDebuggable) {
            debug_state_offset = i;
            break;
        }
    }
    if (debug_state_offset != 0) {
        if (isSet){
            *reinterpret_cast<Runtime::RuntimeDebugState *>(reinterpret_cast<uintptr_t>(*ptr_runtime_instance) +
                                                            debug_state_offset) = Runtime::RuntimeDebugState::kJavaDebuggableAtInit;
        } else {
            *reinterpret_cast<Runtime::RuntimeDebugState *>(reinterpret_cast<uintptr_t>(*ptr_runtime_instance) +
                                                            debug_state_offset) = Runtime::RuntimeDebugState::kNonJavaDebuggable;
        }
    } else {
        LOGE("debug_state_offset is 0");
        return;
    }
}
void set_vmdebug_state_2(bool isSet){
    auto ptr_set_java_debuggable = getArt(false) ->getSymbPrefixFirstAddress("_ZN3art7Runtime17SetJavaDebuggableEb");
    uintptr_t *ptr_runtime_instance = (uintptr_t *) getArt(false)->getSymbAddress("_ZN3art7Runtime9instance_E");
    getArt(true);
    if (ptr_runtime_instance == nullptr){
        return;
    }
    if (ptr_set_java_debuggable == nullptr){
        return;
    }
    void (*set_java_debuggable)(Runtime *, bool) = reinterpret_cast<void (*)(Runtime *, bool)>(ptr_set_java_debuggable);
    auto real_runtime_instance = reinterpret_cast<Runtime *>(*ptr_runtime_instance);
    set_java_debuggable(real_runtime_instance, isSet);
}


extern "C"
JNIEXPORT void JNICALL
Java_fpa_core_NativeCalls_setCookieTrusted(JNIEnv *env, jclass clazz, jobject cookie) {
    auto ptr_dexCookie_setTrusted = getArt(false) ->getSymbPrefixFirstAddress("_ZN3artL18DexFile_setTrustedEP7_JNIEnvP7_jclassP8_jobject");
    getArt(true);
    if (ptr_dexCookie_setTrusted == nullptr){
        LOGE("ptr_dexCookie_setTrusted is nullptr");
        return;
    }
    set_vmdebug_state_1(true);
    set_vmdebug_state_2(true);

    void (*dexfile_settrusted)(JNIEnv*, jclass, jobject) = reinterpret_cast<void (*)(JNIEnv*, jclass, jobject)>(ptr_dexCookie_setTrusted);
    dexfile_settrusted(env, clazz, cookie);
    jthrowable err = nullptr;
    if (env->ExceptionCheck()) {
        LOGE("dexfile_settrusted exception");
        err = env->ExceptionOccurred();
        env->ExceptionClear();
    }
    set_vmdebug_state_1(false);
    set_vmdebug_state_2(false);

    if (err != nullptr) {
        env->Throw(err);
    }
}