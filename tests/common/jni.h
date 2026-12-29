#ifndef TEST_JNI_H
#define TEST_JNI_H
#include <stdint.h>
#define JNIEXPORT
#define JNICALL
#define JNI_VERSION_1_6 0x10006
#define JNI_OK 0
#define JNI_ERR (-1)
typedef int32_t jint;
typedef int64_t jlong;
typedef float jfloat;
typedef double jdouble;
typedef uint8_t jboolean;
typedef void *jobject;
typedef jobject jthrowable;
typedef jobject jclass, jarray, jintArray, jfloatArray, jstring, jfieldID, jmethodID;
typedef union { jint i; jlong j; jfloat f; jdouble d; jobject l; } jvalue;
typedef struct {const char *name, *signature; void *fnPtr;} JNINativeMethod;
typedef const struct Env *JNIEnv;
typedef const struct Vm *JavaVM;
struct Vm {jint (*GetEnv)(JavaVM*,void**,jint);};
struct Env {
    jint (*MonitorEnter)(JNIEnv*,jobject);
    jint (*MonitorExit)(JNIEnv*,jobject);
    jclass (*FindClass)(JNIEnv*,const char*);
    jint (*ThrowNew)(JNIEnv*,jclass,const char*);
    void (*DeleteLocalRef)(JNIEnv*,jobject);
    jboolean (*IsSameObject)(JNIEnv*,jobject,jobject);
    jboolean (*IsInstanceOf)(JNIEnv*,jobject,jclass);
    jboolean (*ExceptionCheck)(JNIEnv*);
    jint (*RegisterNatives)(JNIEnv*,jclass,const JNINativeMethod*,jint);
    jmethodID (*GetStaticMethodID)(JNIEnv*,jclass,const char*,const char*);
    jint (*CallStaticIntMethodA)(JNIEnv*,jclass,jmethodID,const jvalue*);
    jfieldID (*GetStaticFieldID)(JNIEnv*,jclass,const char*,const char*);
    jint (*GetStaticIntField)(JNIEnv*,jclass,jfieldID);
    void (*SetStaticIntField)(JNIEnv*,jclass,jfieldID,jint);
    jfieldID (*GetFieldID)(JNIEnv*,jclass,const char*,const char*);
    jint (*GetIntField)(JNIEnv*,jobject,jfieldID);
    void (*SetIntField)(JNIEnv*,jobject,jfieldID,jint);
    jstring (*NewStringUTF)(JNIEnv*,const char*);
    jint (*GetArrayLength)(JNIEnv*,jarray);
    void (*GetIntArrayRegion)(JNIEnv*,jintArray,jint,jint,jint*);
    void (*SetIntArrayRegion)(JNIEnv*,jintArray,jint,jint,const jint*);
    void (*GetFloatArrayRegion)(JNIEnv*,jfloatArray,jint,jint,jfloat*);
    void (*SetFloatArrayRegion)(JNIEnv*,jfloatArray,jint,jint,const jfloat*);
    jobject (*AllocObject)(JNIEnv*,jclass);
    jmethodID (*GetMethodID)(JNIEnv*,jclass,const char*,const char*);
    void (*CallNonvirtualVoidMethodA)(JNIEnv*,jobject,jclass,jmethodID,const jvalue*);
    jobject (*CallObjectMethodA)(JNIEnv*,jobject,jmethodID,const jvalue*);
    jthrowable (*ExceptionOccurred)(JNIEnv*);
    void (*ExceptionClear)(JNIEnv*);
    jint (*Throw)(JNIEnv*,jthrowable);
    jintArray (*NewIntArray)(JNIEnv*,jint);
    void* (*GetPrimitiveArrayCritical)(JNIEnv*,jarray,jboolean*);
    void (*ReleasePrimitiveArrayCritical)(JNIEnv*,jarray,void*,jint);
};
jint JNI_OnLoad(JavaVM*,void*);
#endif
