#ifndef CHRYSALIS_INTEGRITY_H
#define CHRYSALIS_INTEGRITY_H
/* Verify exactly the single-signer APK v2 or v2+v3 format written by Chrysalis.
 * The JVM's JCA providers perform SHA-256, X.509 parsing and RSA verification. */
#include <stdio.h>
#include <stdlib.h>
#ifdef __ANDROID__
#include <dlfcn.h>
#include <android/log.h>
#endif

#define CHRY_CHUNK 1048576u
#define CHRY_ABIS 4u
#define CHRY_POSITIONS (12u*CHRY_ABIS)
#define CHRY_RECORD (CHRY_POSITIONS+128u)
#define CHRY_KEY 64u
#define CHRY_HEADER 48u
#ifdef CHRYSALIS_BOUND_NATIVE
#define CHRY_COMMIT 32u
#else
#define CHRY_COMMIT 0u
#endif
_Static_assert(sizeof(chry_anchor)==CHRY_HEADER+CHRY_RECORD+CHRY_KEY+CHRY_COMMIT,"integrity layout mismatch");

static FILE *chry_open_apk(void) {
#ifdef __ANDROID__
    /* Resolve this library's containing APK. Also handle extracted lib/<arch>/ files. */
    Dl_info own;
    if (!dladdr((const void *)chry_anchor,&own) || !own.dli_fname) return NULL;
    const char *path=own.dli_fname;
    char apk[4096];
    const char *archive=strstr(path,".apk!/");
    if (archive) {
        size_t n=(size_t)(archive-path)+4;
        if (n>=sizeof(apk)) return NULL;
        memcpy(apk,path,n);
        apk[n]='\0';
    } else {
        size_t n=strlen(path);
        if (n>=sizeof(apk)) return NULL;
        memcpy(apk,path,n+1);
        for (int i=0; i<2; ++i) {
            char *slash=strrchr(apk,'/');
            if (!slash) return NULL;
            *slash='\0';
        }
        char *lib=strrchr(apk,'/');
        if (!lib || strcmp(lib,"/lib") || (size_t)(lib-apk)+sizeof("/base.apk")>sizeof(apk))
            return NULL;
        memcpy(lib,"/base.apk",sizeof("/base.apk"));
    }
    return fopen(apk,"rb");
#else
    /* A desktop JVM runs in an isolated fixture directory and verifies the same data. */
    return fopen("base.apk","rb");
#endif
}

typedef struct { const uint8_t *p; size_t n; } ChrySlice;
typedef struct { ChrySlice data,signature,key,certificate,digest; } ChrySigner;

static uint32_t chry_u32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1]<<8 | (uint32_t)p[2]<<16 | (uint32_t)p[3]<<24;
}
static void chry_put32(uint8_t *p,uint32_t x) {
    for (unsigned i=0;i<4;i++) p[i]=(uint8_t)(x>>(8*i));
}
static int chry_take(ChrySlice *in,ChrySlice *out) {
    if (!in || !out || !in->p || in->n<4) return 0;
    size_t n=chry_u32(in->p);
    if (n>in->n-4) return 0;
    out->p=in->p+4; out->n=n;
    in->p+=4+n; in->n-=4+n;
    return 1;
}
static int chry_one(ChrySlice in,ChrySlice *out) {
    return chry_take(&in,out) && !in.n;
}
static int chry_algorithm(ChrySlice sequence,ChrySlice *bytes) {
    ChrySlice item;
    if (!chry_one(sequence,&item) || item.n<4 || chry_u32(item.p)!=0x0103) return 0;
    item.p+=4; item.n-=4;
    return chry_one(item,bytes);
}
static int chry_sdk(ChrySlice *s) {
    if (s->n<8 || chry_u32(s->p)!=28 || chry_u32(s->p+4)!=0x7fffffff) return 0;
    s->p+=8; s->n-=8;
    return 1;
}
static int chry_signer(ChrySlice pair,int v3,int dual,ChrySigner *out) {
    ChrySlice all,signer,signatures,digests,certs,attributes;
    if (!chry_one(pair,&all) || !chry_one(all,&signer) ||
        !chry_take(&signer,&out->data) || (v3 && !chry_sdk(&signer)) ||
        !chry_take(&signer,&signatures) || !chry_one(signer,&out->key) ||
        !chry_algorithm(signatures,&out->signature) ||
        out->signature.n!=256 || !out->key.n || out->key.n>1024) return 0;
    ChrySlice data=out->data;
    if (!chry_take(&data,&digests) || !chry_take(&data,&certs) ||
        (v3 && !chry_sdk(&data)) || !chry_one(data,&attributes) ||
        !chry_one(certs,&out->certificate) || !out->certificate.n ||
        !chry_algorithm(digests,&out->digest) || out->digest.n!=32) return 0;
    if (v3 || !dual) return attributes.n==0;
    ChrySlice attr;
    return chry_one(attributes,&attr) && attr.n==8 &&
           chry_u32(attr.p)==0xbeeff00d && chry_u32(attr.p+4)==3;
}
static int chry_parse(const uint8_t *b,uint32_t n,ChrySigner *v2,ChrySigner *v3) {
    if (!b || !v2 || !v3 || n<44 || n>CHRY_CHUNK || chry_u32(b)!=n-8 || chry_u32(b+4) ||
        memcmp(b,b+n-24,8) || memcmp(b+n-16,"APK Sig Block 42",16)) return 0;
    ChrySlice old={0},modern={0};
    uint32_t pos=8,end=n-24;
    while (pos<end) {
        if (end-pos<12 || chry_u32(b+pos+4)) return 0;
        uint32_t len=chry_u32(b+pos),id=chry_u32(b+pos+8);
        if (len<4 || len>end-pos-8) return 0;
        ChrySlice *entry=id==0x7109871a ? &old : (id==0xf05368c0 ? &modern : NULL);
        if (!entry || entry->p) return 0;
        entry->p=b+pos+12; entry->n=len-4;
        pos+=len+8;
    }
    if (!old.p || !chry_signer(old,0,modern.p!=NULL,v2)) return 0;
    return !modern.p || (chry_signer(modern,1,1,v3) &&
        v2->certificate.n==v3->certificate.n &&
        !memcmp(v2->certificate.p,v3->certificate.p,v2->certificate.n) &&
        !memcmp(v2->digest.p,v3->digest.p,32));
}

static jbyteArray chry_array(JNIEnv *e,ChrySlice s) {
    jbyteArray a=(*e)->NewByteArray(e,(jsize)s.n);
    if (!a) return NULL;
    (*e)->SetByteArrayRegion(e,a,0,(jsize)s.n,(const jbyte *)s.p);
    return (*e)->ExceptionCheck(e) ? NULL : a;
}
static jobject chry_provider(JNIEnv *e,jclass cls,const char *descriptor,const char *algorithm) {
    jmethodID factory=(*e)->GetStaticMethodID(e,cls,"getInstance",descriptor);
    if (!factory) return NULL;
    jstring name=(*e)->NewStringUTF(e,algorithm);
    if (!name) return NULL;
    jobject obj=(*e)->CallStaticObjectMethod(e,cls,factory,name);
    (*e)->DeleteLocalRef(e,name);
    return (*e)->ExceptionCheck(e) ? NULL : obj;
}
static int chry_rsa(JNIEnv *e,const ChrySigner *signer) {
    jclass cf=(*e)->FindClass(e,"java/security/cert/CertificateFactory");
    if (!cf) return 0;
    jobject provider=chry_provider(e,cf,"(Ljava/lang/String;)Ljava/security/cert/CertificateFactory;","X.509");
    if (!provider) return 0;
    jclass input=(*e)->FindClass(e,"java/io/ByteArrayInputStream");
    if (!input) return 0;
    jmethodID init=(*e)->GetMethodID(e,input,"<init>","([B)V");
    if (!init) return 0;
    jbyteArray der=chry_array(e,signer->certificate);
    if (!der) return 0;
    jobject stream=(*e)->NewObject(e,input,init,der);
    if ((*e)->ExceptionCheck(e) || !stream) return 0;
    jmethodID parse=(*e)->GetMethodID(e,cf,"generateCertificate","(Ljava/io/InputStream;)Ljava/security/cert/Certificate;");
    if (!parse) return 0;
    jobject cert=(*e)->CallObjectMethod(e,provider,parse,stream);
    if ((*e)->ExceptionCheck(e) || !cert) return 0;
    jclass certificate=(*e)->FindClass(e,"java/security/cert/Certificate");
    if (!certificate) return 0;
    jmethodID getkey=(*e)->GetMethodID(e,certificate,"getPublicKey","()Ljava/security/PublicKey;");
    if (!getkey) return 0;
    jobject key=(*e)->CallObjectMethod(e,cert,getkey);
    if ((*e)->ExceptionCheck(e) || !key) return 0;
    jclass keytype=(*e)->FindClass(e,"java/security/Key");
    if (!keytype) return 0;
    jmethodID encode=(*e)->GetMethodID(e,keytype,"getEncoded","()[B");
    if (!encode) return 0;
    jbyteArray spki=(jbyteArray)(*e)->CallObjectMethod(e,key,encode);
    if ((*e)->ExceptionCheck(e) || !spki || (*e)->GetArrayLength(e,spki)!=(jsize)signer->key.n) return 0;
    jbyte bytes[1024];
    (*e)->GetByteArrayRegion(e,spki,0,(jsize)signer->key.n,bytes);
    if ((*e)->ExceptionCheck(e) || memcmp(bytes,signer->key.p,signer->key.n)) return 0;
    jclass sig=(*e)->FindClass(e,"java/security/Signature");
    if (!sig) return 0;
    jobject verifier=chry_provider(e,sig,"(Ljava/lang/String;)Ljava/security/Signature;","SHA256withRSA");
    if (!verifier) return 0;
    jmethodID start=(*e)->GetMethodID(e,sig,"initVerify","(Ljava/security/PublicKey;)V");
    if (!start) return 0;
    (*e)->CallVoidMethod(e,verifier,start,key);
    if ((*e)->ExceptionCheck(e)) return 0;
    jmethodID update=(*e)->GetMethodID(e,sig,"update","([B)V");
    if (!update) return 0;
    jbyteArray payload=chry_array(e,signer->data);
    if (!payload) return 0;
    (*e)->CallVoidMethod(e,verifier,update,payload);
    if ((*e)->ExceptionCheck(e)) return 0;
    jmethodID verify=(*e)->GetMethodID(e,sig,"verify","([B)Z");
    if (!verify) return 0;
    jbyteArray signature=chry_array(e,signer->signature);
    if (!signature) return 0;
    jboolean valid=(*e)->CallBooleanMethod(e,verifier,verify,signature);
    return !(*e)->ExceptionCheck(e) && valid;
}

typedef struct {
    JNIEnv *env;
    jobject piece,root,package;
    jbyteArray buffer;
    jmethodID update,digest;
} ChryHashes;

static int chry_hash_init(JNIEnv *e,ChryHashes *h) {
    h->env=e;
    jclass md=(*e)->FindClass(e,"java/security/MessageDigest");
    if (!md) return 0;
    h->update=(*e)->GetMethodID(e,md,"update","([BII)V");
    if (!h->update) return 0;
    h->digest=(*e)->GetMethodID(e,md,"digest","()[B");
    if (!h->digest) return 0;
    const char *descriptor="(Ljava/lang/String;)Ljava/security/MessageDigest;";
    h->piece=chry_provider(e,md,descriptor,"SHA-256");
    if (!h->piece) return 0;
    h->root=chry_provider(e,md,descriptor,"SHA-256");
    if (!h->root) return 0;
    h->package=chry_provider(e,md,descriptor,"SHA-256");
    if (!h->package) return 0;
    h->buffer=(*e)->NewByteArray(e,CHRY_CHUNK+5);
    return h->buffer!=NULL;
}
static int chry_update(ChryHashes *h,jobject md,const uint8_t *data,size_t n) {
    JNIEnv *e=h->env;
    if (n>CHRY_CHUNK+5) return 0;
    (*e)->SetByteArrayRegion(e,h->buffer,0,(jsize)n,(const jbyte *)data);
    if ((*e)->ExceptionCheck(e)) return 0;
    (*e)->CallVoidMethod(e,md,h->update,h->buffer,(jint)0,(jint)n);
    return !(*e)->ExceptionCheck(e);
}
static int chry_digest(ChryHashes *h,jobject md,uint8_t out[32]) {
    JNIEnv *e=h->env;
    jbyteArray bytes=(jbyteArray)(*e)->CallObjectMethod(e,md,h->digest);
    if ((*e)->ExceptionCheck(e) || !bytes || (*e)->GetArrayLength(e,bytes)!=32) return 0;
    (*e)->GetByteArrayRegion(e,bytes,0,32,(jbyte *)out);
    (*e)->DeleteLocalRef(e,bytes);
    return !(*e)->ExceptionCheck(e);
}
static int chry_read(FILE *f,uint32_t pos,void *out,size_t n) {
    return f && out && fseek(f,(long)pos,SEEK_SET)==0 && fread(out,1,n,f)==n;
}
/* Clear only intersections, including records that cross a 1 MiB boundary. */
static void chry_zero(uint8_t *data,uint64_t pos,uint32_t len,uint64_t offset,uint32_t count) {
    uint64_t first=pos>offset?pos:offset;
    uint64_t last=pos+len<offset+count?pos+len:offset+count;
    if (first<last) memset(data+(size_t)(first-pos),0,(size_t)(last-first));
}

#ifdef CHRYSALIS_BOUND_NATIVE
/* Reconstruct the native root from the measured certificate and normalized APK.
 * The root commitment follows the asset slot, inside the hashed ELF bytes. */
static int chry_native_open(ChryHashes *h,const uint8_t *pad,
                            const uint8_t *cert,const uint8_t *package_digest) {
    uint8_t data[2+CHRY_HEADER+96]={6,1},check[32],key[32]={0};
    const size_t prefix=2+CHRY_HEADER;
    for (size_t i=0;i<CHRY_HEADER;++i) data[2+i]=chry_anchor[i];
    memcpy(data+prefix,cert,32);
    memcpy(data+prefix+32,package_digest,32);
    memcpy(data+prefix+64,pad+32,32);
    int ok=chry_update(h,h->piece,data,sizeof(data)) && chry_digest(h,h->piece,key);
    if (ok) {
        data[1]=2;
        for (size_t i=0;i<32;++i) {
            key[i]^=pad[i];
            data[prefix+i]=key[i];
        }
        ok=chry_update(h,h->piece,data,prefix+32) && chry_digest(h,h->piece,check);
        if (ok) {
            uint8_t mismatch=0;
            for (size_t i=0;i<32;++i)
                mismatch|=(uint8_t)(check[i]^chry_anchor[CHRY_HEADER+CHRY_RECORD+CHRY_KEY+i]);
            JNIEnv *e=h->env;
            const jbyte zero[32]={0};
            (*e)->SetByteArrayRegion(e,h->buffer,(jsize)prefix,32,zero);
            ok=!(*e)->ExceptionCheck(e) && !mismatch;
        }
    }
    if (ok) for (size_t i=0;i<32;++i) chry_native_key[i]=key[i];
    for (size_t i=0;i<32;++i) {
        ((volatile uint8_t *)key)[i]=0;
        ((volatile uint8_t *)data)[prefix+i]=0;
    }
    return ok;
}
#endif

static int chry_contents(FILE *f,ChryHashes *h,const ChrySigner *s,uint32_t start,
                         uint32_t cd,uint32_t end,uint8_t *buf) {
    uint8_t record[CHRY_RECORD],cert[32],digest[32],framing[5]={0x5a};
    for (size_t i=0;i<CHRY_RECORD;++i) record[i]=chry_anchor[CHRY_HEADER+i];
    uint32_t rows=0,previous=0,previous_cd=0;
    /* Every ABI carries the identical slot, masked pins and masked asset key.
     * Require non-overlapping, sorted positions followed only by zero rows. */
    for (uint32_t i=0;i<CHRY_ABIS;++i) {
        const uint8_t *row=record+12*i;
        uint32_t local=chry_u32(row),slot=chry_u32(row+4),central=chry_u32(row+8);
        if (!local && !slot && !central) continue;
        if (rows!=i || local<14 || local<previous || slot<CHRY_HEADER+4 ||
            local>slot-CHRY_HEADER-4 || slot>start || start-slot<CHRY_RECORD+CHRY_KEY+CHRY_COMMIT ||
            central<start || central<previous_cd || central-start>end-cd ||
            end-cd-(central-start)<4) return 0;
        if (!chry_read(f,slot-CHRY_HEADER,buf,sizeof(chry_anchor))) return 0;
        for (size_t j=0;j<sizeof(chry_anchor);++j) if (buf[j]!=chry_anchor[j]) return 0;
        previous=slot+CHRY_RECORD+CHRY_KEY+CHRY_COMMIT;
        previous_cd=central+4;
        ++rows;
    }
    if (!rows) return 0;
    if (!chry_update(h,h->piece,s->certificate.p,s->certificate.n) ||
        !chry_digest(h,h->piece,cert)) return 0;
    for (size_t i=0;i<32;++i) if (cert[i]!=(record[CHRY_POSITIONS+i]^record[CHRY_POSITIONS+64+i])) return 0;
    if (!chry_rsa(h->env,s)) return 0;

    /* APK v2 resets the chunk boundary for each section. The second digest
     * covers the unsigned ZIP stream, normalizing each slot and its two CRCs. */
    const uint32_t positions[3]={0,cd,end},sizes[3]={start,end-cd,22};
    uint32_t count=0;
    for (int i=0;i<3;++i) count+=sizes[i]/CHRY_CHUNK+(sizes[i]%CHRY_CHUNK!=0);
    chry_put32(framing+1,count);
    if (!chry_update(h,h->root,framing,5)) return 0;
    uint64_t pos=0;
    for (int i=0;i<3;++i) {
        uint32_t used=0;
        while (used<sizes[i]) {
            uint32_t n=sizes[i]-used;
            if (n>CHRY_CHUNK) n=CHRY_CHUNK;
            uint8_t *data=buf+5;
            if (!chry_read(f,positions[i]+used,data,n)) return 0;
            if (i==2) chry_put32(data+16,start);
            buf[0]=0xa5;
            chry_put32(buf+1,n);
            if (!chry_update(h,h->piece,buf,n+5) || !chry_digest(h,h->piece,digest) ||
                !chry_update(h,h->root,digest,32)) return 0;
            for (uint32_t j=0;j<rows;++j) {
                const uint8_t *row=record+12*j;
                chry_zero(data,pos,n,chry_u32(row),4);
                chry_zero(data,pos,n,chry_u32(row+4),CHRY_RECORD);
                chry_zero(data,pos,n,chry_u32(row+8),4);
            }
            if (!chry_update(h,h->package,data,n)) return 0;
            pos+=n;
            used+=n;
        }
    }
    if (!chry_digest(h,h->root,digest) || memcmp(digest,s->digest.p,32) ||
        !chry_digest(h,h->package,digest)) return 0;
    for (size_t i=0;i<32;++i) if (digest[i]!=(record[CHRY_POSITIONS+32+i]^record[CHRY_POSITIONS+96+i])) return 0;
#ifdef CHRYSALIS_BOUND_NATIVE
    return chry_native_open(h,record+CHRY_POSITIONS,cert,digest);
#else
    return 1;
#endif
}

static int chry_check_apk(JNIEnv *e,FILE *file,int *dual) {
    if (!e || !*e || !file || !dual || fseek(file,0,SEEK_END)!=0) return 0;
    long size=ftell(file);
    if (size<66 || (uint64_t)size>UINT32_MAX) return 0;
    uint32_t end=(uint32_t)size-22;
    uint8_t eocd[22],footer[24];
    if (!chry_read(file,end,eocd,22) || chry_u32(eocd)!=0x06054b50 ||
        chry_u32(eocd+4) || memcmp(eocd+8,eocd+10,2) || eocd[20] || eocd[21]) return 0;
    uint32_t cd=chry_u32(eocd+16);
    if (cd<44 || cd>end || chry_u32(eocd+12)!=end-cd ||
        !chry_read(file,cd-24,footer,24) || chry_u32(footer+4)) return 0;
    uint32_t len=chry_u32(footer);
    if (len<36 || len>CHRY_CHUNK-8 || len>cd-8) return 0;
    len+=8;
    uint32_t start=cd-len;
    uint8_t *block=(uint8_t *)malloc(len),*buf=(uint8_t *)malloc(CHRY_CHUNK+5);
    ChrySigner signer,modern={0};
    ChryHashes hashes;
    int ok=block && buf && chry_read(file,start,block,len) && chry_parse(block,len,&signer,&modern)
        && (!modern.data.p || chry_rsa(e,&modern))
        && chry_hash_init(e,&hashes) && chry_contents(file,&hashes,&signer,start,cd,end,buf);
    *dual=ok && modern.data.p!=NULL;
    free(buf);
    free(block);
    return ok;
}
static int chry_verify_integrity(JNIEnv *e) {
    if (!e || !*e || (*e)->PushLocalFrame(e,96)!=JNI_OK) return 0;
    FILE *file=chry_open_apk();
    int dual=0;
    int ok=file && chry_check_apk(e,file,&dual);
    if (file) fclose(file);
    if ((*e)->ExceptionCheck(e)) {
        (*e)->ExceptionClear(e);
        ok=0;
    }
    (*e)->PopLocalFrame(e,NULL);
#ifdef __ANDROID__
    __android_log_write(ok?ANDROID_LOG_INFO:ANDROID_LOG_ERROR,"Chrysalis",
                        ok?(dual?"APK v2+v3 signer and package verified":"APK v2 signer and package verified")
                          :"APK integrity rejected before registration");
#endif
    return ok;
}
#endif
