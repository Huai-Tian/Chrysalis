#include "jni.h"
#include <assert.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static JNIEnv env;
static const JNINativeMethod *methods;
static int count, bias=8, constructed, arithmetic, other;
static jthrowable pending;
static jint scratch[6];
static jint object;
static int invalid_string;

static int depth,acquired,released,fail_exit,same_calls;
static jint enter(JNIEnv *e,jobject obj){
    assert(e==&env && obj==&object && !pending);
    ++depth; ++acquired; return JNI_OK;
}
static jint leave(JNIEnv *e,jobject obj){
    assert(e==&env && obj==&object && !pending && depth>0);
    if (fail_exit) { fail_exit=0; pending=&other; return JNI_ERR; }
    --depth; ++released; return JNI_OK;
}
static jint get_env(JavaVM *vm, void **dest, jint version) {
    assert(vm && version==JNI_VERSION_1_6);
    *dest=&env;
    return JNI_OK;
}
static jclass find(JNIEnv *e,const char *name){assert(e==&env);return (jclass)name;}
static jint reg(JNIEnv *e,jclass c,const JNINativeMethod *list,jint n){
    assert(e==&env && !strcmp(c,"demo/Calc") && n==25);
    methods=list; count=n; return JNI_OK;
}
static void drop(JNIEnv *e,jobject o){assert(e==&env && o);}
static jboolean same(JNIEnv *e,jobject a,jobject b){(void)e;++same_calls;return a==b;}
static jboolean instance(JNIEnv *e,jobject o,jclass c){
    (void)e;assert(o && !pending);
    if (!strcmp(c,"java/lang/Throwable")) return o==&arithmetic || o==&other;
    if (!strcmp(c,"java/lang/ArithmeticException")) return o==&arithmetic;
    if (!strcmp(c,"demo/Calc")) return o==&object;
    if (!strcmp(c,"java/lang/String")) return !invalid_string;
    return !strcmp(c,"java/lang/Object") || !strcmp(c,"[I");
}
static jboolean exception(JNIEnv *e){(void)e;return pending!=NULL;}
static jthrowable occurred(JNIEnv *e){(void)e;return pending;}
static void clear(JNIEnv *e){(void)e;pending=NULL;}
static jint throw_obj(JNIEnv *e,jthrowable t){(void)e;assert(!pending);pending=t;return 0;}
static jintArray new_ints(JNIEnv *e,jint n){(void)e;assert(n==3 || n==6);return scratch;}
static void *critical(JNIEnv *e,jarray a,jboolean *copy){(void)e;(void)copy;return a;}
static void release(JNIEnv *e,jarray a,void *p,jint mode){(void)e;assert(p==a && !mode);}
static jint fail(JNIEnv *e,jclass k,const char *message){
    if (!strcmp(k,"java/lang/ClassCastException")) { pending=&other; return 0; }
    if (!strcmp(k,"java/lang/NullPointerException")) { pending=&other; return 0; }
    (void)e;assert(!strcmp(k,"java/lang/ArithmeticException") && !strcmp(message,"/ by zero"));
    pending=&arithmetic;return 0;
}
static jmethodID abs_id(JNIEnv *e,jclass k,const char *name,const char *sig){
    (void)e;assert(!strcmp(k,"java/lang/Math") && !strcmp(name,"abs") && !strcmp(sig,"(I)I"));return k;
}
static jint call(JNIEnv *e,jclass k,jmethodID id,const jvalue *args){
    (void)e;assert(id==k);
    return args[0].i<0 && args[0].i!=INT_MIN ? -args[0].i : args[0].i;
}
static jfieldID field(JNIEnv *e,jclass k,const char *name,const char *sig){
    (void)e;assert(!strcmp(k,"demo/Calc") && !strcmp(sig,"I"));
    if (!strcmp(name,"bias")) return &bias;
    assert(!strcmp(name,"value"));return &object;
}
static jint get(JNIEnv *e,jobject o,jfieldID id){(void)e;assert(o);return *(jint*)id;}
static void set(JNIEnv *e,jobject o,jfieldID id,jint v){(void)e;assert(o);*(jint*)id=v;}
static jstring text(JNIEnv *e,const char *s){
    static char owned[128];
    (void)e; assert(strlen(s)<sizeof(owned));
    memcpy(owned,s,strlen(s)+1);
    return (jstring)owned;
}
static jint length(JNIEnv *e,jarray a){(void)e;assert(a);return 3;}
static void load(JNIEnv *e,jintArray a,jint pos,jint len,jint *out){
    (void)e;assert(pos>=0 && pos<3 && len==1);*out=((jint*)a)[pos];
}
static void store(JNIEnv *e,jintArray a,jint pos,jint len,const jint *v){
    (void)e;assert(pos==0 && (len==1 || len==3 || len==6));memcpy(a,v,(size_t)len*sizeof(jint));
}
static jobject alloc(JNIEnv *e,jclass c){(void)e;assert(!strcmp(c,"java/lang/Object"));return &object;}
static jmethodID ctor(JNIEnv *e,jclass k,const char *name,const char *sig){
    (void)e;
    if (!strcmp(k,"java/lang/String")) {
        assert(!strcmp(name,"intern") && !strcmp(sig,"()Ljava/lang/String;"));
    } else {assert(!strcmp(name,"<init>") && !strcmp(sig,"()V"));}
    return k;
}
static jobject intern(JNIEnv *e,jobject s,jmethodID id,const jvalue *args){
    (void)e;assert(!args && !strcmp(id,"java/lang/String"));return s;
}
static void init(JNIEnv *e,jobject o,jclass k,jmethodID id,const jvalue *args){
    (void)e;assert(o==&object && k==id && !args);++constructed;
}
static void *resolve(const char *name,const char *sig){
    for(int i=0;i<count;i++) if(!strcmp(methods[i].name,name)){
        assert(!strcmp(methods[i].signature,sig));return methods[i].fnPtr;
    }
    assert(0);return NULL;
}
#define FN(type,name,sig) ((type)resolve(name,sig))
typedef jint (*Int)(JNIEnv*,jobject,jint);
typedef jint (*Ints)(JNIEnv*,jobject,jint,jint);
typedef jint (*Array)(JNIEnv*,jobject,jintArray);
typedef jlong (*Wide)(JNIEnv*,jobject,jlong);
typedef jfloat (*Float)(JNIEnv*,jobject,jfloat,jfloat);
typedef jdouble (*Double)(JNIEnv*,jobject,jdouble,jdouble);
typedef jint (*Cmp)(JNIEnv*,jobject,jdouble,jdouble);
typedef jobject (*Obj)(JNIEnv*,jobject);
typedef void (*Void)(JNIEnv*,jobject);

int main(void){
    const struct Env table={
        enter,leave,find,fail,drop,same,instance,exception,reg,abs_id,call,field,get,set,field,get,set,
        text,length,load,store,NULL,NULL,alloc,ctor,init,intern,
        occurred,clear,throw_obj,new_ints,critical,release
    };
    env=&table;
    const struct Vm vtable={get_env};
    JavaVM vm=&vtable;
    JavaVM bad=NULL;
    assert(JNI_OnLoad(NULL,NULL)==JNI_ERR);
    assert(JNI_OnLoad(&bad,NULL)==JNI_ERR);
    assert(JNI_OnLoad(&vm,NULL)==JNI_VERSION_1_6);
    Int loop=FN(Int,"loop","(I)I");
    for(int i=-4;i<=512;i++) assert(loop(&env,NULL,i)==(i>0 ? i*(i+1)/2 : 0));
    assert((uint32_t)loop(&env,NULL,100000)==(uint32_t)UINT64_C(5000050000));
    assert(FN(Int,"bridge","(I)I")(&env,NULL,-34)==42 && bias==42);
    FN(Void,"clear","()V")(&env,NULL);assert(bias==0);
    assert(FN(Int,"range","(I)I")(&env,NULL,-13)==13);
    assert(FN(Int,"reverse","(I)I")(&env,NULL,-5)==128);
    assert((uint32_t)FN(Int,"reverse","(I)I")(&env,NULL,INT_MIN)==UINT32_C(0x8000007b));
    assert(FN(Int,"update","(I)I")(&env,&object,17)==17 && object==17);
    assert(FN(Wide,"wide","(J)J")(&env,NULL,INT64_C(4000000000))==INT64_C(-8000000000));
    assert(FN(Float,"floatAdd","(FF)F")(&env,NULL,2.5f,-0.25f)==2.25f);
    assert(FN(Double,"distance","(DD)D")(&env,NULL,7.5,2.0)==5.5);
    assert(FN(Cmp,"compare","(DD)I")(&env,NULL,NAN,0)==1);
    assert(FN(Cmp,"compare","(DD)I")(&env,NULL,-10,4)==-1);
    assert(!strcmp(FN(Obj,"text","()Ljava/lang/String;")(&env,NULL),"hello"));
    /* Wrong reference types never reach the JVM or update the field. */
    invalid_string=1;
    assert(!FN(Obj,"text","()Ljava/lang/String;")(&env,NULL) && pending==&other);
    invalid_string=0; clear(&env);
    FN(Int,"update","(I)I")(&env,&other,31);
    assert(pending==&other && object==17); clear(&env);
    assert(loop(NULL,NULL,3)==0);
    assert(FN(Obj,"make","()Ljava/lang/Object;")(&env,NULL)==&object && constructed==1);
    jint array[3]={4,8,9};
    assert(FN(Array,"array","([I)I")(&env,NULL,array)==7 && array[0]==7);
    Ints divide=FN(Ints,"divide","(II)I");
    assert(divide(&env,NULL,INT_MIN,-1)==INT_MIN);
    assert(divide(&env,NULL,-10,3)==-3);
    assert(!pending);divide(&env,NULL,2,0);assert(pending);
    clear(&env);
    Int packed=FN(Int,"packed","(I)I"), sparse=FN(Int,"sparse","(I)I");
    assert(packed(&env,NULL,-1)==3 && packed(&env,NULL,0)==7);
    assert(packed(&env,NULL,INT_MIN)==-1 && packed(&env,NULL,1)==-1);
    assert(sparse(&env,NULL,-100)==3 && sparse(&env,NULL,999)==7);
    assert(sparse(&env,NULL,-1)==-1 && sparse(&env,NULL,1000)==-1);
    assert(FN(Int,"initArray","(I)I")(&env,NULL,3)==-2 && scratch[0]==3 && scratch[2]==17);
    Array is_calc=FN(Array,"isCalc","(Ljava/lang/Object;)I");
    assert(is_calc(&env,NULL,&object)==1 && !is_calc(&env,NULL,NULL) && !is_calc(&env,NULL,&other));
    Ints catcher=FN(Ints,"catcher","(II)I");
    assert(catcher(&env,NULL,14,2)==7 && catcher(&env,NULL,14,0)==0 && !pending);
    Array throw_it=FN(Array,"throwIt","(Ljava/lang/Throwable;)I");
    assert(throw_it(&env,NULL,&arithmetic)==1 && !pending);
    throw_it(&env,NULL,&other);assert(pending==&other);clear(&env);
    typedef jint (*Locked)(JNIEnv*,jobject,jobject,jint,jint);
    typedef void (*Early)(JNIEnv*,jobject,jobject);
    typedef void (*Rethrow)(JNIEnv*,jobject,jobject,jthrowable);
    typedef jintArray (*Filled)(JNIEnv*,jobject,jint,jint,jint);
    typedef jintArray (*Range)(JNIEnv*,jobject,jint,jint,jint,jint,jint,jint);
    Locked locked=FN(Locked,"locked","(Ljava/lang/Object;II)I");
    assert(locked(&env,NULL,&object,8,2)==4 && depth==0);
    locked(&env,NULL,&object,8,0);assert(pending==&arithmetic && depth==0);clear(&env);
    locked(&env,NULL,NULL,8,2);assert(pending==&other && depth==0);clear(&env);
    FN(Early,"unwind","(Ljava/lang/Object;)V")(&env,NULL,&object);
    assert(!pending && depth==0);
    FN(Rethrow,"throwLocked","(Ljava/lang/Object;Ljava/lang/Throwable;)V")(&env,NULL,&object,&other);
    assert(pending==&other && depth==0 && acquired==8 && released==8);clear(&env);
    /* The first monitor-exit is the final instruction inside the try.
     * Dalvik dispatches its failure at the next PC. No second explicit
     * exit via the catch-all, only the wrapper's residual cleanup. */
    fail_exit=1; same_calls=0;
    locked(&env,NULL,&object,12,3);
    assert(pending==&other && depth==0 && same_calls==1 && acquired==9 && released==9);clear(&env);
    jint *shorts=FN(Filled,"filled","(III)[I")(&env,NULL,17,-5,30);
    assert(shorts[0]==30 && shorts[1]==17 && shorts[2]==-5);
    jint *longs=FN(Range,"filledRange","(IIIIII)[I")(&env,NULL,12,-9,3,4,5,6);
    assert(longs[0]==12 && longs[1]==-9 && longs[2]==3 && longs[3]==4 && longs[4]==5 && longs[5]==6);
    puts("C11 mock JNI: 25 registered methods, monitors, filled arrays, caught and uncaught exceptions, equivalence OK");
    return 0;
}
