#include "chry.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

/* Test double for the provider boundary. The Java interop test performs
 * independent real AES-GCM decryption against Rust output. */
static int provider(void *ctx, const uint8_t nonce[12], const uint8_t *aad,
                    size_t aad_len, const uint8_t *sealed, size_t len, uint8_t *plain) {
    assert(nonce==aad+12 && aad_len==48 && sealed==aad+48 && len==34);
    if (len!=34) return 0;
    memset(plain,0xa5,18);
    if (!ctx) return 0;
    memset(plain,0,18);
    plain[0]=1;
    plain[12]=1;
    plain[16]=14;
    return 1;
}
static int rows(void *ctx, const uint8_t nonce[12], const uint8_t *aad,
                size_t aad_len, const uint8_t *sealed, size_t len, uint8_t *plain) {
    (void)ctx; (void)nonce; (void)aad; (void)sealed;
    assert(aad_len==72 && len==48);
    memset(plain,0,32);
    plain[0]=plain[16]=1;
    return 1;
}
int main(void) {
    uint8_t data[82]={'C','H','R','Y',1,0,24,0,1};
    uint8_t plain[18]={0};
    data[24]=1; data[28]=9; data[36]=18; data[40]=1;
    chry_archive a;
    chry_body body;
    assert(chry_open(NULL,data,sizeof(data),plain,sizeof(plain),provider,&a)==CHRY_FORMAT);
    assert(chry_open(&a,data,sizeof(data),data,sizeof(data),provider,&a)==CHRY_FORMAT);
    assert(chry_open(&a,data,sizeof(data),plain,sizeof(plain)-1,provider,&a)==CHRY_FORMAT);
    for (size_t n=0;n<sizeof(data);n++)
        assert(chry_open(&a,data,n,plain,sizeof(plain),provider,&a)==CHRY_FORMAT);
    assert(chry_open(&a,data,sizeof(data),plain,sizeof(plain),provider,NULL)==CHRY_AUTH);
    assert(!a.index && !plain[0] && !plain[17]);
    assert(chry_open(&a,data,sizeof(data),plain,sizeof(plain),provider,&a)==CHRY_OK);
    assert(chry_find(&a,1,8,&body)==CHRY_MISSING);
    assert(chry_find(&a,1,9,&body)==CHRY_OK && body.len==18 && body.bytes[16]==14);
    assert(chry_request(&a,NULL,35,"unknown",1,9)==CHRY_UNSUPPORTED);
    data[35]=0xff;
    assert(chry_find(&a,1,9,&body)==CHRY_FORMAT && !body.bytes && !body.len);
    data[35]=0;
    assert(chry_find(NULL,1,9,&body)==CHRY_FORMAT && !body.bytes);
    chry_close(&a);
    assert(!plain[0] && !plain[16]);
    chry_close(&a);
    chry_close(NULL);
    uint8_t multi[120]={'C','H','R','Y',1,0,24,0,2},buf[32];
    multi[36]=multi[60]=multi[56]=16;
    multi[40]=multi[64]=1;
    assert(chry_open(&a,multi,sizeof(multi),buf,sizeof(buf),rows,NULL)==CHRY_FORMAT);
    assert(!buf[0] && !buf[16]);
    multi[52]=1;
    assert(chry_open(&a,multi,sizeof(multi),buf,sizeof(buf),rows,NULL)==CHRY_OK);
    chry_close(&a);
    puts("C11 CHRY index and fail-closed adapter: equivalence OK");
    return 0;
}
