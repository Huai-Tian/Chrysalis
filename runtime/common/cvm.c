/* Keep every read inside this method, including both kinds of switch table. */
typedef struct {
    const volatile uint8_t *mask;
    unsigned lane;
    uint32_t start, end;
} ChryCode;
static inline int chry_has(ChryCode code, uint32_t p, uint32_t count) {
    return code.mask && code.end<=sizeof(cvm_stream) && p>=code.start &&
           p<=code.end && count<=code.end-p;
}
static inline uint64_t operand(ChryCode code,uint32_t p, unsigned count) {
    if (count>8 || !chry_has(code,p,count)) return 0;
    uint64_t v=0;
    for (unsigned i=0; i<count && (size_t)p<sizeof(cvm_stream); ++i,++p) {
        uint8_t byte=(uint8_t)(cvm_stream[p]^code.mask[p%32u]);
#ifdef CHRYSALIS_OBFUSCATE
        byte^=chry_native_key[(p+code.lane)%32u];
#endif
        v|=(uint64_t)byte<<(8u*i);
    }
    return v;
}
static inline uint32_t fetch(ChryCode code,uint32_t *pc, unsigned count) {
    if (!pc || count>4 || !chry_has(code,*pc,count)) return 0;
    uint32_t p=*pc;
    *pc+=count;
    return (uint32_t)operand(code,p,count);
}
static inline uint32_t select_pc(ChryCode code,uint32_t base, int32_t key, int packed) {
    if (!chry_has(code,base,2)) return code.end;
    uint32_t n=fetch(code,&base,2);
    if (!chry_has(code,base,packed ? 4+4*n : 8*n)) return code.end;
    if (packed) {
        int32_t first=(int32_t)fetch(code,&base,4);
        uint32_t i=(uint32_t)key-(uint32_t)first;
        return i<n ? (uint32_t)operand(code,base+4*i,4) : base+4*n;
    }
    uint32_t lo=0, hi=n;
    while (lo<hi) {
        uint32_t mid=lo+(hi-lo)/2;
        int32_t k=(int32_t)operand(code,base+8*mid,4);
        if (key==k) return (uint32_t)operand(code,base+8*mid+4,4);
        if (key<k) hi=mid;
        else lo=mid+1;
    }
    return base+8*n;
}
