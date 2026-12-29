#ifndef CHRYSALIS_JNI_RT_H
#define CHRYSALIS_JNI_RT_H
#include <jni.h>
#include <stdint.h>
#include <stddef.h>
#include <limits.h>
#include <math.h>
#include <float.h>
#include <string.h>
#include <stdlib.h>

/* A wide Dalvik pair lives in its low register. References have a separate slot
 * so a zero bit-pattern also represents the null constant. */
typedef struct {
    union { uint64_t bits; int64_t j; uint32_t u; int32_t i; float f; double d; };
    jobject l;
} R;
static inline R bits(uint64_t x) { R r = {0}; r.bits=x; return r; }
static inline R ref(jobject x) { R r = {0}; r.l=x; return r; }
static inline R real32(float x) { R r = {0}; r.f=x; return r; }
static inline R real64(double x) { R r = {0}; r.d=x; return r; }

#ifdef CHRYSALIS_OBFUSCATE
static inline uint64_t chry_share(uint64_t value,unsigned lane) {
    return value^(uint64_t)chry_native_key[lane%32u];
}
#endif

/* Dalvik string constants share interned identity, even across methods. */
static inline R intern_literal(JNIEnv *e, jstring s) {
    if (!s) return ref(NULL);
    jclass k=(*e)->FindClass(e,"java/lang/String");
    jobject v=NULL;
    if (k) {
        jmethodID id=(*e)->GetMethodID(e,k,"intern","()Ljava/lang/String;");
        if (id) v=(*e)->CallObjectMethodA(e,s,id,NULL);
        (*e)->DeleteLocalRef(e,k);
    }
    (*e)->DeleteLocalRef(e,s);
    return ref(v);
}
static inline R literal(JNIEnv *e, const char *utf) {
    return intern_literal(e,(*e)->NewStringUTF(e,utf));
}
#if defined(CHRYSALIS_LITERAL_SIZE)
/* Both inputs are volatile so optimized builds must read the encoded bytes.
 * Only NewStringUTF sees the temporary modified UTF-8 representation. */
static inline R masked_literal(JNIEnv *e, const volatile uint8_t *cipher,
                               const volatile uint8_t *mask, size_t len, unsigned lane) {
    char text[CHRYSALIS_LITERAL_SIZE];
    if (!e || !*e || !cipher || !mask || len>=sizeof(text)) return ref(NULL);
    (void)lane;
    for (size_t i=0; i<len; ++i) {
        uint8_t byte=(uint8_t)(cipher[i]^mask[i]);
#ifdef CHRYSALIS_OBFUSCATE
        byte^=chry_native_key[(lane+i)%32u];
#endif
        ((unsigned char *)text)[i]=byte;
    }
    text[len]='\0';
    jstring s=(*e)->NewStringUTF(e,text);
    volatile char *wipe=text;
    for (size_t i=0; i<=len; ++i) wipe[i]=0;
    return intern_literal(e,s);
}
#endif

static inline void raise_java(JNIEnv *e, const char *type, const char *message) {
    if (!e || !*e || (*e)->ExceptionCheck(e)) return;
    jclass k=(*e)->FindClass(e,type);
    if (k) { (*e)->ThrowNew(e,k,message); (*e)->DeleteLocalRef(e,k); }
}
static inline int missing(JNIEnv *e, jobject v) {
    if (v) return 0;
    raise_java(e,"java/lang/NullPointerException","null reference");
    return 1;
}
/* Reject incompatible JNI receivers before calling array accessors. */
static inline int chry_require(JNIEnv *e,jobject obj,const char *descriptor) {
    if (missing(e,obj)) return 0;
    jclass k=(*e)->FindClass(e,descriptor);
    if (!k) return 0;
    int ok=(*e)->IsInstanceOf(e,obj,k);
    (*e)->DeleteLocalRef(e,k);
    if (!ok) raise_java(e,"java/lang/ClassCastException","invalid JNI receiver");
    return ok;
}
static inline R chry_length(JNIEnv *e,jobject obj) {
    static const char *const types[]={"[Ljava/lang/Object;","[I","[B","[J","[C","[Z","[S","[F","[D"};
    if (missing(e,obj)) return bits(0);
    for (size_t i=0;i<sizeof(types)/sizeof(types[0]);++i) {
        jclass k=(*e)->FindClass(e,types[i]);
        if (!k) return bits(0);
        int ok=(*e)->IsInstanceOf(e,obj,k);
        (*e)->DeleteLocalRef(e,k);
        if (ok) return bits((uint32_t)(*e)->GetArrayLength(e,(jarray)obj));
    }
    raise_java(e,"java/lang/ClassCastException","array-length");
    return bits(0);
}
/* One stack per native invocation. JNI local object references stay valid until
 * the wrapper returns, even if a Dalvik register is overwritten. Never release a
 * monitor belonging to a caller. Common lock depths need no allocation. */
typedef struct {
    jobject small[4],*heap;
    size_t count, capacity;
} ChryLocks;
static inline void chry_enter(JNIEnv *e,ChryLocks *locks,jobject obj) {
    if (missing(e,obj)) return;
    if (locks->count>=4 && locks->count>=locks->capacity) {
        if (locks->capacity>SIZE_MAX/2/sizeof(jobject)) {
            raise_java(e,"java/lang/OutOfMemoryError","monitor depth");
            return;
        }
        size_t n=locks->capacity ? locks->capacity*2 : 8;
        jobject *p=(jobject *)realloc(locks->heap,n*sizeof(jobject));
        if (!p) { raise_java(e,"java/lang/OutOfMemoryError","monitor stack"); return; }
        if (!locks->capacity) memcpy(p,locks->small,sizeof(locks->small));
        locks->heap=p;
        locks->capacity=n;
    }
    if ((*e)->MonitorEnter(e,obj)!=JNI_OK) {
        if (!(*e)->ExceptionCheck(e)) raise_java(e,"java/lang/IllegalMonitorStateException","monitor-enter");
        return;
    }
    jobject *items=locks->heap ? locks->heap : locks->small;
    items[locks->count++]=obj;
}
static inline void chry_exit(JNIEnv *e,ChryLocks *locks,jobject obj) {
    if (missing(e,obj)) return;
    jobject *items=locks->heap ? locks->heap : locks->small;
    size_t i=locks->count;
    while (i && !(*e)->IsSameObject(e,items[i-1],obj)) --i;
    if (!i) { raise_java(e,"java/lang/IllegalMonitorStateException","monitor-exit"); return; }
    if ((*e)->MonitorExit(e,items[i-1])!=JNI_OK) {
        if (!(*e)->ExceptionCheck(e)) raise_java(e,"java/lang/IllegalMonitorStateException","monitor-exit");
        return;
    }
    if (i<locks->count) memmove(items+i-1,items+i,(locks->count-i)*sizeof(*items));
    --locks->count;
}
/* Keep locks during local catch dispatch. Unwind residual acquisitions only on
 * wrapper exit, preserving the first throwable across every cleanup JNI call. */
static inline void chry_unlock_all(JNIEnv *e,ChryLocks *locks) {
    if (locks->count) {
        jthrowable first=(*e)->ExceptionOccurred(e);
        if (first) (*e)->ExceptionClear(e);
        jobject *items=locks->heap ? locks->heap : locks->small;
        while (locks->count) {
            jint rc=(*e)->MonitorExit(e,items[--locks->count]);
            if (rc!=JNI_OK && !(*e)->ExceptionCheck(e))
                raise_java(e,"java/lang/IllegalMonitorStateException","monitor cleanup");
            if ((*e)->ExceptionCheck(e)) {
                if (!first) first=(*e)->ExceptionOccurred(e);
                (*e)->ExceptionClear(e);
            }
        }
        if (first) { (*e)->Throw(e,first); (*e)->DeleteLocalRef(e,first); }
    }
    free(locks->heap);
    locks->heap=NULL;
    locks->capacity=0;
}
/* Only inspection and clearing calls are legal with a pending JNI exception.
 * Restore the original throwable if none of the ordered clauses matches. */
static inline int match_exception(JNIEnv *e, R *caught, const char *const *types, unsigned count) {
    jthrowable t=(*e)->ExceptionOccurred(e);
    if (!t) return -1;
    (*e)->ExceptionClear(e);
    for (unsigned i=0; i<count; ++i) {
        if (types[i]) {
            jclass k=(*e)->FindClass(e,types[i]);
            if (!k) {
                (*e)->ExceptionClear(e);
                break;
            }
            int match=(*e)->IsInstanceOf(e,t,k);
            (*e)->DeleteLocalRef(e,k);
            if (!match) continue;
        }
        *caught=ref(t);
        return (int)i;
    }
    (*e)->Throw(e,t);
    (*e)->DeleteLocalRef(e,t);
    return -1;
}
static inline int branch(JNIEnv *e, int op, R x, R y) {
    if (op<2 && (x.l || y.l))
        return (!!(*e)->IsSameObject(e,x.l,y.l)) != op;
    switch (op) {
        case 0: return x.i==y.i;
        case 1: return x.i!=y.i;
        case 2: return x.i<y.i;
        case 3: return x.i>=y.i;
        case 4: return x.i>y.i;
        default: return x.i<=y.i;
    }
}
static inline R compare(int op, R a, R b) {
    if (op==4) return bits((uint32_t)((a.j>b.j)-(a.j<b.j)));
    double x=op<2 ? a.f : a.d, y=op<2 ? b.f : b.d;
    if (isnan(x) || isnan(y)) return bits((op&1) ? 1 : UINT32_MAX);
    return bits((uint32_t)((x>y)-(x<y)));
}
static inline int64_t convert(double v, int wide) {
    if (isnan(v)) return 0;
    int64_t hi=wide ? INT64_MAX : INT32_MAX;
    int64_t lo=wide ? INT64_MIN : INT32_MIN;
    if (v>=(double)hi) return hi;
    if (v<=(double)lo) return lo;
    return (int64_t)v;
}
/* Dalvik rounds to binary32. Avoid an out-of-range narrowing conversion
 * and account for values that still round to the largest finite float. */
static inline float chry_narrow(double v) {
    if (isnan(v)) return NAN;
    if (fabs(v)>(double)FLT_MAX) {
        float magnitude=fabs(v)>=0x1.ffffffp127 ? INFINITY : FLT_MAX;
        return signbit(v) ? -magnitude : magnitude;
    }
    return (float)v;
}
static inline double chry_zero_divisor(double x,double y) {
    if (isnan(x) || x==0.0) return NAN;
    return (!!signbit(x) != !!signbit(y)) ? -INFINITY : INFINITY;
}
static inline R unary(int op, R x) {
    switch (op) {
        case 0: return bits(0u-x.u);
        case 1: return bits(~x.u);
        case 2: return bits(0-x.bits);
        case 3: return bits(~x.bits);
        case 4: return real32(-x.f);
        case 5: return real64(-x.d);
        case 6: return bits((uint64_t)(int64_t)x.i);
        case 7: return real32((float)x.i);
        case 8: return real64((double)x.i);
        case 9: return bits(x.u);
        case 10: return real32((float)x.j);
        case 11: return real64((double)x.j);
        case 12: return bits((uint32_t)convert(x.f,0));
        case 13: return bits((uint64_t)convert(x.f,1));
        case 14: return real64(x.f);
        case 15: return bits((uint32_t)convert(x.d,0));
        case 16: return bits((uint64_t)convert(x.d,1));
        case 17: return real32(chry_narrow(x.d));
        case 18: return bits((uint32_t)(int8_t)x.u);
        case 19: return bits((uint16_t)x.u);
        default: return bits((uint32_t)(int16_t)x.u);
    }
}
/* Use unsigned operations for wrapping Java arithmetic. Never evaluate
 * MIN_VALUE / -1 or an out-of-range signed shift in C. */
static inline R binary(JNIEnv *e, int op, R a, R b) {
    if (op==32) return bits(b.u-a.u);
    if (op>=27) {
        switch(op) {
            case 27: return real64(a.d+b.d);
            case 28: return real64(a.d-b.d);
            case 29: return real64(a.d*b.d);
            case 30: return real64(b.d==0.0 ? chry_zero_divisor(a.d,b.d) : a.d/b.d);
            default: return real64(b.d==0.0 || isinf(a.d) ? NAN : fmod(a.d,b.d));
        }
    }
    if (op>=22) {
        switch(op) {
            case 22: return real32(a.f+b.f);
            case 23: return real32(a.f-b.f);
            case 24: return real32(a.f*b.f);
            case 25: return real32(b.f==0.0f ? chry_narrow(chry_zero_divisor(a.f,b.f)) : a.f/b.f);
            default: return real32(b.f==0.0f || isinf(a.f) ? NAN : fmodf(a.f,b.f));
        }
    }
    int wide=op>=11;
    int64_t sx=wide ? a.j : a.i, sy=wide ? b.j : b.i;
    uint64_t x=wide ? a.bits : a.u, y=wide ? b.bits : b.u;
    unsigned n=b.u & (wide ? 63u : 31u);
    uint64_t v;
    switch (op%11) {
        case 0: v=x+y; break;
        case 1: v=x-y; break;
        case 2: v=x*y; break;
        case 3:
        case 4:
            if (!sy) {
                raise_java(e,"java/lang/ArithmeticException","/ by zero");
                return bits(0);
            }
            if (sx==INT64_MIN && sy==-1) v=op%11==3 ? x : 0;
            else v=(uint64_t)(op%11==3 ? sx/sy : sx%sy);
            break;
        case 5: v=x&y; break;
        case 6: v=x|y; break;
        case 7: v=x^y; break;
        case 8: v=x<<n; break;
        case 9: v=sx<0 ? ~((~(uint64_t)sx)>>n) : x>>n; break;
        default: v=x>>n; break;
    }
    return bits(wide ? v : (uint32_t)v);
}
#endif
