#ifndef CHRYSALIS_ASSETS_H
#define CHRYSALIS_ASSETS_H
/* JNI_OnLoad publishes readiness after registration. Direct APK builds also
 * require a verified package pin. AAB delivery authenticates each asset by GCM. */
/* Some JVMs can resolve exported natives during JNI_OnLoad. Publish only
 * once all registrations succeed, including to callers on other threads. */
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
static volatile long chry_ready;
static void chry_publish_assets(void) { (void)_InterlockedExchange(&chry_ready,1); }
static int chry_assets_ready(void) { return _InterlockedCompareExchange(&chry_ready,0,0)!=0; }
#else
#include <stdatomic.h>
static atomic_int chry_ready;
static void chry_publish_assets(void) { atomic_store_explicit(&chry_ready,1,memory_order_release); }
static int chry_assets_ready(void) { return atomic_load_explicit(&chry_ready,memory_order_acquire); }
#endif

JNIEXPORT jobject JNICALL Java_org_chrysalis_assets_ChrysalisAssets_nativeKey(
    JNIEnv *e, jclass owner) {
    (void)owner;
    if (!e || !*e) return NULL;
    if (!chry_assets_ready()) {
        jclass failure=(*e)->FindClass(e,"java/lang/SecurityException");
        if (failure) (*e)->ThrowNew(e,failure,"Chrysalis asset reader not ready");
        return NULL;
    }
    jclass spec=(*e)->FindClass(e,"javax/crypto/spec/SecretKeySpec");
    if (!spec) return NULL;
    jmethodID init=(*e)->GetMethodID(e,spec,"<init>","([BLjava/lang/String;)V");
    if (!init) return NULL;
    jstring algorithm=(*e)->NewStringUTF(e,"AES");
    if (!algorithm) return NULL;
    jbyteArray bytes=(*e)->NewByteArray(e,32);
    if (!bytes) return NULL;
#ifdef CHRYSALIS_BUNDLE
    _Static_assert(sizeof(chry_anchor)==48+64,"bundle key layout mismatch");
    const volatile uint8_t *masked=chry_anchor+48;
#else
    const volatile uint8_t *masked=chry_anchor+CHRY_HEADER+CHRY_RECORD;
#endif
    jbyte key[32];
    for (unsigned i=0;i<32;++i) key[i]=(jbyte)(masked[i]^masked[i+32]);
    (*e)->SetByteArrayRegion(e,bytes,0,32,key);
    for (unsigned i=0;i<32;++i) ((volatile jbyte *)key)[i]=0;
    if ((*e)->ExceptionCheck(e)) return NULL;
    jobject result=(*e)->NewObject(e,spec,init,bytes,algorithm);
    jthrowable pending=(*e)->ExceptionOccurred(e);
    if (pending) (*e)->ExceptionClear(e);
    /* SecretKeySpec copied its input. Clear the temporary Java array too. */
    (*e)->SetByteArrayRegion(e,bytes,0,32,key);
    if ((*e)->ExceptionCheck(e)) return NULL;
    if (pending) {
        (*e)->Throw(e,pending);
        return NULL;
    }
    return result;
}
#endif
