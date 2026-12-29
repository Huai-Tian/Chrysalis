/* Included after the generated translation unit to test private C11 helpers. */
#include <assert.h>
#include <stdio.h>

static int failed;
static jclass lookup(JNIEnv *e,const char *name) { (void)e; return (jclass)name; }
static jint fail(JNIEnv *e, jclass c, const char *message) {
    (void)e; (void)message;
    assert(!strcmp(c,"java/lang/VerifyError") || !strcmp(c,"java/lang/ClassCastException"));
    failed++;
    return JNI_OK;
}
static void drop(JNIEnv *e,jobject o) { (void)e; (void)o; }
static jboolean no(JNIEnv *e) { (void)e; return 0; }
static jboolean incompatible(JNIEnv *e,jobject obj,jclass c) {
    (void)e; (void)obj; (void)c; return 0;
}

void test_limits(void) {
    static const struct Env table={
        .FindClass=lookup, .ThrowNew=fail, .ExceptionCheck=no,
        .DeleteLocalRef=drop, .IsInstanceOf=incompatible
    };
    JNIEnv env=&table;
    R frame[1]={bits(7)};
    uint32_t end=(uint32_t)sizeof(cvm_stream);
    ChryCode range={cvm_mask,0,1,end};
    assert(!chry_has(range,0,1) && !chry_has(range,UINT32_MAX,2));
    assert(!operand(range,1,9) && !operand(range,end,1));
    uint32_t pc=end-1;
    assert(!fetch(range,&pc,2) && pc==end-1);
    assert(select_pc(range,pc,1,0)==end && select_pc(range,pc,1,1)==end);
    (void)cvm_exec(&env,frame,UINT_MAX,NULL,cvm_mask,1,0,0);
    (void)cvm_exec(&env,frame,0,NULL,NULL,1,0,0);
    (void)cvm_exec(&env,frame,0,NULL,cvm_mask,0,0,0);
    assert(failed==3 && frame[0].i==7);
    assert(chry_length(&env,frame).i==0 && failed==4);
    assert(isnan(binary(NULL,25,real32(0),real32(0)).f));
    assert(isnan(binary(NULL,26,real32(2),real32(0)).f));
    assert(isnan(binary(NULL,31,real64(INFINITY),real64(1)).d));
    assert(binary(NULL,30,real64(-2),real64(-0.0)).d==INFINITY);
    assert(binary(NULL,25,real32(3),real32(-0.0f)).f==-INFINITY);
    assert(unary(17,real64(DBL_MAX)).f==INFINITY);
    assert(unary(17,real64(-DBL_MAX)).f==-INFINITY);
    assert(unary(17,real64((double)FLT_MAX)).f==FLT_MAX);
    assert(unary(17,real64(0x1.fffffe8p127)).f==FLT_MAX);
    assert(unary(17,real64(0x1.ffffffp127)).f==INFINITY);
    assert(binary(NULL,14,bits(UINT64_C(1)<<63),bits(UINT64_MAX)).j==INT64_MIN);
    puts("C11 bounds and Java numeric equivalence OK");
}
