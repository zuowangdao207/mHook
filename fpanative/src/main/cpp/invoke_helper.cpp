#include <jni.h>
#include <vector>
#include <cstring>

namespace {

jclass findClass(JNIEnv *env, const char *name) {
    return env->FindClass(name);
}

void throwByName(JNIEnv *env, const char *class_name, const char *message) {
    jclass clazz = findClass(env, class_name);
    if (clazz != nullptr) {
        env->ThrowNew(clazz, message);
    }
}

jobject newInvocationTargetException(JNIEnv *env, jthrowable cause) {
    jclass ite_class = findClass(env, "java/lang/reflect/InvocationTargetException");
    if (ite_class == nullptr) {
        return nullptr;
    }
    jmethodID ctor = env->GetMethodID(ite_class, "<init>", "(Ljava/lang/Throwable;)V");
    if (ctor == nullptr) {
        return nullptr;
    }
    return env->NewObject(ite_class, ctor, cause);
}

jobject boxBoolean(JNIEnv *env, jboolean value) {
    jclass clazz = findClass(env, "java/lang/Boolean");
    jmethodID method = env->GetStaticMethodID(clazz, "valueOf", "(Z)Ljava/lang/Boolean;");
    return env->CallStaticObjectMethod(clazz, method, value);
}

jobject boxByte(JNIEnv *env, jbyte value) {
    jclass clazz = findClass(env, "java/lang/Byte");
    jmethodID method = env->GetStaticMethodID(clazz, "valueOf", "(B)Ljava/lang/Byte;");
    return env->CallStaticObjectMethod(clazz, method, value);
}

jobject boxChar(JNIEnv *env, jchar value) {
    jclass clazz = findClass(env, "java/lang/Character");
    jmethodID method = env->GetStaticMethodID(clazz, "valueOf", "(C)Ljava/lang/Character;");
    return env->CallStaticObjectMethod(clazz, method, value);
}

jobject boxShort(JNIEnv *env, jshort value) {
    jclass clazz = findClass(env, "java/lang/Short");
    jmethodID method = env->GetStaticMethodID(clazz, "valueOf", "(S)Ljava/lang/Short;");
    return env->CallStaticObjectMethod(clazz, method, value);
}

jobject boxInt(JNIEnv *env, jint value) {
    jclass clazz = findClass(env, "java/lang/Integer");
    jmethodID method = env->GetStaticMethodID(clazz, "valueOf", "(I)Ljava/lang/Integer;");
    return env->CallStaticObjectMethod(clazz, method, value);
}

jobject boxLong(JNIEnv *env, jlong value) {
    jclass clazz = findClass(env, "java/lang/Long");
    jmethodID method = env->GetStaticMethodID(clazz, "valueOf", "(J)Ljava/lang/Long;");
    return env->CallStaticObjectMethod(clazz, method, value);
}

jobject boxFloat(JNIEnv *env, jfloat value) {
    jclass clazz = findClass(env, "java/lang/Float");
    jmethodID method = env->GetStaticMethodID(clazz, "valueOf", "(F)Ljava/lang/Float;");
    return env->CallStaticObjectMethod(clazz, method, value);
}

jobject boxDouble(JNIEnv *env, jdouble value) {
    jclass clazz = findClass(env, "java/lang/Double");
    jmethodID method = env->GetStaticMethodID(clazz, "valueOf", "(D)Ljava/lang/Double;");
    return env->CallStaticObjectMethod(clazz, method, value);
}

jstring getClassName(JNIEnv *env, jobject class_object) {
    jclass class_class = findClass(env, "java/lang/Class");
    jmethodID get_name = env->GetMethodID(class_class, "getName", "()Ljava/lang/String;");
    return static_cast<jstring>(env->CallObjectMethod(class_object, get_name));
}

bool fillPrimitiveValue(JNIEnv *env, const char *type_name, jobject arg, jvalue *out) {
    if (std::strcmp(type_name, "boolean") == 0) {
        jclass boolean_class = findClass(env, "java/lang/Boolean");
        if (!env->IsInstanceOf(arg, boolean_class)) {
            throwByName(env, "java/lang/IllegalArgumentException", "Expected java.lang.Boolean for boolean parameter");
            return false;
        }
        jmethodID boolean_value = env->GetMethodID(boolean_class, "booleanValue", "()Z");
        out->z = env->CallBooleanMethod(arg, boolean_value);
        return !env->ExceptionCheck();
    }
    if (std::strcmp(type_name, "char") == 0) {
        jclass character_class = findClass(env, "java/lang/Character");
        if (!env->IsInstanceOf(arg, character_class)) {
            throwByName(env, "java/lang/IllegalArgumentException", "Expected java.lang.Character for char parameter");
            return false;
        }
        jmethodID char_value = env->GetMethodID(character_class, "charValue", "()C");
        out->c = env->CallCharMethod(arg, char_value);
        return !env->ExceptionCheck();
    }

    jclass number_class = findClass(env, "java/lang/Number");
    if (!env->IsInstanceOf(arg, number_class)) {
        throwByName(env, "java/lang/IllegalArgumentException", "Expected java.lang.Number for numeric primitive parameter");
        return false;
    }
    if (std::strcmp(type_name, "byte") == 0) {
        jmethodID method = env->GetMethodID(number_class, "byteValue", "()B");
        out->b = env->CallByteMethod(arg, method);
    } else if (std::strcmp(type_name, "short") == 0) {
        jmethodID method = env->GetMethodID(number_class, "shortValue", "()S");
        out->s = env->CallShortMethod(arg, method);
    } else if (std::strcmp(type_name, "int") == 0) {
        jmethodID method = env->GetMethodID(number_class, "intValue", "()I");
        out->i = env->CallIntMethod(arg, method);
    } else if (std::strcmp(type_name, "long") == 0) {
        jmethodID method = env->GetMethodID(number_class, "longValue", "()J");
        out->j = env->CallLongMethod(arg, method);
    } else if (std::strcmp(type_name, "float") == 0) {
        jmethodID method = env->GetMethodID(number_class, "floatValue", "()F");
        out->f = env->CallFloatMethod(arg, method);
    } else if (std::strcmp(type_name, "double") == 0) {
        jmethodID method = env->GetMethodID(number_class, "doubleValue", "()D");
        out->d = env->CallDoubleMethod(arg, method);
    } else {
        throwByName(env, "java/lang/IllegalArgumentException", "Unsupported primitive parameter type");
        return false;
    }
    return !env->ExceptionCheck();
}

bool fillArgumentValue(JNIEnv *env, jobject parameter_type, jobject arg, jvalue *out) {
    jstring type_name_string = getClassName(env, parameter_type);
    if (env->ExceptionCheck() || type_name_string == nullptr) {
        return false;
    }

    const char *type_name = env->GetStringUTFChars(type_name_string, nullptr);
    if (type_name == nullptr) {
        env->DeleteLocalRef(type_name_string);
        return false;
    }

    bool is_primitive = std::strcmp(type_name, "boolean") == 0
            || std::strcmp(type_name, "byte") == 0
            || std::strcmp(type_name, "char") == 0
            || std::strcmp(type_name, "short") == 0
            || std::strcmp(type_name, "int") == 0
            || std::strcmp(type_name, "long") == 0
            || std::strcmp(type_name, "float") == 0
            || std::strcmp(type_name, "double") == 0;

    bool ok = true;
    if (is_primitive) {
        if (arg == nullptr) {
            throwByName(env, "java/lang/IllegalArgumentException", "Primitive parameter does not accept null");
            ok = false;
        } else {
            ok = fillPrimitiveValue(env, type_name, arg, out);
        }
    } else {
        out->l = arg;
    }

    env->ReleaseStringUTFChars(type_name_string, type_name);
    env->DeleteLocalRef(type_name_string);
    return ok;
}

bool buildJValues(JNIEnv *env, jobjectArray parameter_types, jobjectArray args, std::vector<jvalue> &values) {
    jsize parameter_count = parameter_types == nullptr ? 0 : env->GetArrayLength(parameter_types);
    jsize arg_count = args == nullptr ? 0 : env->GetArrayLength(args);
    if (parameter_count != arg_count) {
        throwByName(env, "java/lang/IllegalArgumentException", "Argument count does not match executable parameter count");
        return false;
    }

    values.resize(static_cast<size_t>(parameter_count));
    for (jsize i = 0; i < parameter_count; ++i) {
        jobject parameter_type = env->GetObjectArrayElement(parameter_types, i);
        jobject arg = args == nullptr ? nullptr : env->GetObjectArrayElement(args, i);
        if (!fillArgumentValue(env, parameter_type, arg, &values[static_cast<size_t>(i)])) {
            env->DeleteLocalRef(parameter_type);
            if (arg != nullptr) {
                env->DeleteLocalRef(arg);
            }
            return false;
        }
        env->DeleteLocalRef(parameter_type);
        if (arg != nullptr) {
            env->DeleteLocalRef(arg);
        }
    }
    return true;
}

} // namespace

extern "C"
JNIEXPORT jobject JNICALL
Java_fpa_core_InvokeHelper_invokeSpecialNative(JNIEnv *env, jclass, jobject executable,
                                               jobject this_object, jobjectArray args) {
    if (executable == nullptr) {
        throwByName(env, "java/lang/NullPointerException", "executable == null");
        return nullptr;
    }
    if (this_object == nullptr) {
        throwByName(env, "java/lang/NullPointerException", "thisObject == null");
        return nullptr;
    }

    jclass executable_class = env->GetObjectClass(executable);
    jmethodID get_declaring_class = env->GetMethodID(executable_class, "getDeclaringClass", "()Ljava/lang/Class;");
    jmethodID get_parameter_types = env->GetMethodID(executable_class, "getParameterTypes", "()[Ljava/lang/Class;");

    jobject declaring_class_obj = env->CallObjectMethod(executable, get_declaring_class);
    if (env->ExceptionCheck() || declaring_class_obj == nullptr) {
        return nullptr;
    }
    auto declaring_class = static_cast<jclass>(declaring_class_obj);

    if (!env->IsInstanceOf(this_object, declaring_class)) {
        throwByName(env, "java/lang/IllegalArgumentException", "thisObject is not an instance of the executable declaring class");
        return nullptr;
    }

    jobjectArray parameter_types = static_cast<jobjectArray>(env->CallObjectMethod(executable, get_parameter_types));
    if (env->ExceptionCheck()) {
        return nullptr;
    }

    std::vector<jvalue> values;
    if (!buildJValues(env, parameter_types, args, values)) {
        return nullptr;
    }

    jmethodID method_id = env->FromReflectedMethod(executable);
    if (method_id == nullptr) {
        throwByName(env, "java/lang/IllegalArgumentException", "Failed to resolve reflected executable to jmethodID");
        return nullptr;
    }

    jclass method_class = findClass(env, "java/lang/reflect/Method");
    jclass constructor_class = findClass(env, "java/lang/reflect/Constructor");
    if (env->IsInstanceOf(executable, constructor_class)) {
        env->CallNonvirtualVoidMethodA(this_object, declaring_class, method_id, values.empty() ? nullptr : values.data());
        if (env->ExceptionCheck()) {
            jthrowable cause = env->ExceptionOccurred();
            env->ExceptionClear();
            jobject wrapped = newInvocationTargetException(env, cause);
            if (wrapped != nullptr) {
                env->Throw(static_cast<jthrowable>(wrapped));
            } else {
                env->Throw(cause);
            }
            return nullptr;
        }
        return nullptr;
    }

    if (!env->IsInstanceOf(executable, method_class)) {
        throwByName(env, "java/lang/IllegalArgumentException", "Unsupported executable type");
        return nullptr;
    }

    jmethodID get_return_type = env->GetMethodID(method_class, "getReturnType", "()Ljava/lang/Class;");
    jobject return_type = env->CallObjectMethod(executable, get_return_type);
    if (env->ExceptionCheck() || return_type == nullptr) {
        return nullptr;
    }

    jstring return_name_string = getClassName(env, return_type);
    if (env->ExceptionCheck() || return_name_string == nullptr) {
        return nullptr;
    }
    const char *return_name = env->GetStringUTFChars(return_name_string, nullptr);
    if (return_name == nullptr) {
        return nullptr;
    }

    jobject result = nullptr;
    if (std::strcmp(return_name, "void") == 0) {
        env->CallNonvirtualVoidMethodA(this_object, declaring_class, method_id, values.empty() ? nullptr : values.data());
    } else if (std::strcmp(return_name, "boolean") == 0) {
        result = boxBoolean(env, env->CallNonvirtualBooleanMethodA(this_object, declaring_class, method_id, values.empty() ? nullptr : values.data()));
    } else if (std::strcmp(return_name, "byte") == 0) {
        result = boxByte(env, env->CallNonvirtualByteMethodA(this_object, declaring_class, method_id, values.empty() ? nullptr : values.data()));
    } else if (std::strcmp(return_name, "char") == 0) {
        result = boxChar(env, env->CallNonvirtualCharMethodA(this_object, declaring_class, method_id, values.empty() ? nullptr : values.data()));
    } else if (std::strcmp(return_name, "short") == 0) {
        result = boxShort(env, env->CallNonvirtualShortMethodA(this_object, declaring_class, method_id, values.empty() ? nullptr : values.data()));
    } else if (std::strcmp(return_name, "int") == 0) {
        result = boxInt(env, env->CallNonvirtualIntMethodA(this_object, declaring_class, method_id, values.empty() ? nullptr : values.data()));
    } else if (std::strcmp(return_name, "long") == 0) {
        result = boxLong(env, env->CallNonvirtualLongMethodA(this_object, declaring_class, method_id, values.empty() ? nullptr : values.data()));
    } else if (std::strcmp(return_name, "float") == 0) {
        result = boxFloat(env, env->CallNonvirtualFloatMethodA(this_object, declaring_class, method_id, values.empty() ? nullptr : values.data()));
    } else if (std::strcmp(return_name, "double") == 0) {
        result = boxDouble(env, env->CallNonvirtualDoubleMethodA(this_object, declaring_class, method_id, values.empty() ? nullptr : values.data()));
    } else {
        result = env->CallNonvirtualObjectMethodA(this_object, declaring_class, method_id, values.empty() ? nullptr : values.data());
    }

    env->ReleaseStringUTFChars(return_name_string, return_name);
    env->DeleteLocalRef(return_name_string);

    if (env->ExceptionCheck()) {
        jthrowable cause = env->ExceptionOccurred();
        env->ExceptionClear();
        jobject wrapped = newInvocationTargetException(env, cause);
        if (wrapped != nullptr) {
            env->Throw(static_cast<jthrowable>(wrapped));
        } else {
            env->Throw(cause);
        }
        return nullptr;
    }
    return result;
}

