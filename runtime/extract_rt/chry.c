#include "chry.h"
#include <string.h>
#include <stdlib.h>

static uint32_t read32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1]<<8) |
           ((uint32_t)p[2]<<16) | ((uint32_t)p[3]<<24);
}

void chry_close(chry_archive *a) {
    if (!a) return;
    volatile uint8_t *p=a->plaintext;
    if (p) for (size_t i=0;i<a->size;i++) p[i]=0;
    memset(a,0,sizeof(*a));
}

static int compare_ids(const void *a,const void *b) {
    uint64_t x=*(const uint64_t *)a,y=*(const uint64_t *)b;
    return (x>y)-(x<y);
}

chry_status chry_open(chry_archive *a, const uint8_t *data, size_t len,
    uint8_t *out, size_t capacity, chry_gcm_open provider, void *ctx) {
    static const uint8_t header[]={'C','H','R','Y',1,0,24,0};
    if (!a) return CHRY_FORMAT;
    memset(a,0,sizeof(*a));
    if (!data || !out || len<40 || memcmp(header,data,8)) return CHRY_FORMAT;
    uint32_t count=read32(data+8);
    /* Every authenticated row needs 24 bytes of index and at least 16 of body. */
    if (count>(len-40)/40) return CHRY_FORMAT;
    size_t aad=24+(size_t)count*24, n=len-aad-16;
    uintptr_t src=(uintptr_t)data,dst=(uintptr_t)out;
    if (n>capacity || (n && (dst>=src ? dst-src<len : src-dst<n))) return CHRY_FORMAT;
    /* Reject impossible extents before the provider receives its output buffer.
     * No field is trusted for lookup until authentication and shape validation. */
    size_t extent=0;
    for (uint32_t i=0;i<count;i++) {
        const uint8_t *row=data+24+(size_t)i*24;
        size_t bytes=read32(row+12);
        if (read32(row+8)!=extent || bytes<16 || bytes>n-extent) return CHRY_FORMAT;
        extent+=bytes;
    }
    if (extent!=n) return CHRY_FORMAT;
    chry_archive temp={data+24,out,n,count};
    if (!provider || provider(ctx,data+12,data,aad,data+aad,len-aad,out)!=1) {
        chry_close(&temp);
        return CHRY_AUTH;
    }
    size_t pos=0;
    for (uint32_t i=0;i<count;i++) {
        const uint8_t *row=temp.index+(size_t)i*24;
        size_t size=read32(row+12);
        if (read32(row+8)!=pos || size<16 || size>n-pos || memcmp(out+pos,row+16,8)) {
            chry_close(&temp);
            return CHRY_FORMAT;
        }
        pos+=size;
    }
    if (pos!=n) { chry_close(&temp); return CHRY_FORMAT; }
    if (count>1) {
        /* count <= (len-40)/40 also bounds this allocation on 32-bit ABIs. */
        uint64_t *ids=(uint64_t *)malloc(sizeof(*ids)*count);
        if (!ids) { chry_close(&temp); return CHRY_FORMAT; }
        for (uint32_t i=0;i<count;i++) {
            const uint8_t *row=temp.index+(size_t)i*24;
            ids[i]=((uint64_t)read32(row)<<32)|read32(row+4);
        }
        qsort(ids,count,sizeof(*ids),compare_ids);
        for (uint32_t i=1;i<count;i++) if (ids[i]==ids[i-1]) {
            free(ids);
            chry_close(&temp);
            return CHRY_FORMAT;
        }
        free(ids);
    }
    *a=temp;
    return CHRY_OK;
}

chry_status chry_find(const chry_archive *a, uint32_t dex, uint32_t method, chry_body *body) {
    if (!body) return CHRY_FORMAT;
    body->bytes=NULL;
    body->len=0;
    if (!a || !a->index || !a->plaintext || a->count>a->size/16) return CHRY_FORMAT;
    for (uint32_t i=0;i<a->count;i++) {
        const uint8_t *p=a->index+(size_t)i*24;
        if (read32(p)==dex && read32(p+4)==method) {
            size_t offset=read32(p+8),len=read32(p+12);
            if (offset>a->size || len<16 || len>a->size-offset) return CHRY_FORMAT;
            body->bytes=a->plaintext+offset;
            body->len=len;
            return CHRY_OK;
        }
    }
    return CHRY_MISSING;
}

chry_status chry_request(const chry_archive *a, const chry_adapter *adapter,
    int api, const char *build, uint32_t dex, uint32_t method) {
    if (!adapter || !adapter->supports || !adapter->materialize || !build ||
        api<34 || api>36 || !adapter->supports(api,build)) return CHRY_UNSUPPORTED;
    chry_body body;
    chry_status status=chry_find(a,dex,method,&body);
    if (status!=CHRY_OK) return status;
    return adapter->materialize(dex,method,body);
}
