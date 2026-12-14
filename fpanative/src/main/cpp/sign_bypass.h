#pragma once

#include <jni.h>

jboolean do_io_redirect(JNIEnv *env, jclass clazz, jstring source_, jstring target_);
jboolean do_io_redirect_mix(JNIEnv *env, jclass clazz, jstring source_, jstring target_);
void do_io_redirect_dobby(JNIEnv *env, jclass clazz, jstring source_, jstring target_);
void mix_binder_pm_redirect_register(JNIEnv *env);
