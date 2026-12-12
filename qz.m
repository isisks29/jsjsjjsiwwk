// qz.m v19 —— 抓"自校验用的哈希"
//
// 结论已经收敛：cracked2 会静默消失、atexit 不跑、信号处理器不触发、
// _exit/exit 也拦不到 → 它是被 SIGKILL 或者裸 syscall 干掉的，
// 而且只在我们改了 qxt 的 __TEXT 之后才发生。
// 这就是加固壳的完整性自校验：算一遍自己的代码哈希，对不上就自杀。
//
// 破解它的唯一不流血的办法：让它算出来的哈希"对得上"。
// 也就是——把壳里存着的那个"期望哈希值"改成我们改完代码后的哈希。
// 期望值通常存在 __DATA（可写、且不在被哈希的范围内），改它是纯数据操作，
// 不碰任何代码页，也就不会触发签名/自校验。
//
// v19 先做第一步：把 CC_SHA256 每次调用的 (数据位置, 长度, 结果) 抓出来，
// 用来确认它到底在哈希哪一段、以及是不是在哈希 qxt 的 __TEXT。
//
// 编译：
//   xcrun --sdk iphoneos clang -arch arm64 -dynamiclib -O0 -g0 -mios-version-min=13.0 \
//     -framework Foundation -framework UIKit -fobjc-arc -o qz.dylib qz.m

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <mach-o/dyld.h>
#import <CommonCrypto/CommonDigest.h>
#import <dispatch/dispatch.h>
#import <string.h>
#import <stdint.h>
#import <stdio.h>

#pragma mark - SHA-256（自带实现，外部不依赖）

typedef struct { uint32_t h[8]; uint64_t len; uint8_t buf[64]; size_t n; } qz_sha;

static const uint32_t K[64] = {
 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

#define ROR(x,n) (((x)>>(n))|((x)<<(32-(n))))

static void qz_block(qz_sha *s, const uint8_t *p) {
    uint32_t w[64], a,b,c,d,e,f,g,h,t1,t2;
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[i*4]<<24)|((uint32_t)p[i*4+1]<<16)|((uint32_t)p[i*4+2]<<8)|p[i*4+3];
    for (int i = 16; i < 64; i++)
        w[i] = w[i-16] + (ROR(w[i-15],7)^ROR(w[i-15],18)^(w[i-15]>>3))
             + w[i-7] + (ROR(w[i-2],17)^ROR(w[i-2],19)^(w[i-2]>>10));
    a=s->h[0]; b=s->h[1]; c=s->h[2]; d=s->h[3]; e=s->h[4]; f=s->h[5]; g=s->h[6]; h=s->h[7];
    for (int i = 0; i < 64; i++) {
        t1 = h + (ROR(e,6)^ROR(e,11)^ROR(e,25)) + ((e&f)^(~e&g)) + K[i] + w[i];
        t2 = (ROR(a,2)^ROR(a,13)^ROR(a,22)) + ((a&b)^(a&c)^(b&c));
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    s->h[0]+=a; s->h[1]+=b; s->h[2]+=c; s->h[3]+=d;
    s->h[4]+=e; s->h[5]+=f; s->h[6]+=g; s->h[7]+=h;
}

static void qz_sha_init(qz_sha *s) {
    s->h[0]=0x6a09e667; s->h[1]=0xbb67ae85; s->h[2]=0x3c6ef372; s->h[3]=0xa54ff53a;
    s->h[4]=0x510e527f; s->h[5]=0x9b05688c; s->h[6]=0x1f83d9ab; s->h[7]=0x5be0cd19;
    s->len=0; s->n=0;
}
static void qz_sha_upd(qz_sha *s, const uint8_t *d, size_t l) {
    s->len += (uint64_t)l * 8;
    while (l--) {
        s->buf[s->n++] = *d++;
        if (s->n == 64) { qz_block(s, s->buf); s->n = 0; }
    }
}
static void qz_sha_fin(qz_sha *s, uint8_t *out) {
    uint64_t bits = s->len;
    uint8_t pad = 0x80;
    qz_sha_upd(s, &pad, 1);
    uint8_t z = 0;
    while (s->n != 56) qz_sha_upd(s, &z, 1);
    uint8_t b[8];
    for (int i = 0; i < 8; i++) b[i] = (uint8_t)(bits >> (56 - 8*i));
    s->len = 0;
    for (int i = 0; i < 8; i++) {
        s->buf[s->n++] = b[i];
        if (s->n == 64) { qz_block(s, s->buf); s->n = 0; }
    }
    for (int i = 0; i < 8; i++) {
        out[i*4]   = (uint8_t)(s->h[i] >> 24);
        out[i*4+1] = (uint8_t)(s->h[i] >> 16);
        out[i*4+2] = (uint8_t)(s->h[i] >> 8);
        out[i*4+3] = (uint8_t)(s->h[i]);
    }
}

#pragma mark - 日志

static NSMutableString *gLog = nil;
static void QZAdd(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    if (!gLog) gLog = [NSMutableString new];
    if (gLog.length < 60000) { [gLog appendString:s]; [gLog appendString:@"\n"]; }
    @try { [UIPasteboard generalPasteboard].string = gLog; } @catch (NSException *e) { }
}

static int QZFindQXT(uintptr_t *baseOut, uintptr_t *endOut) {
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (!nm || !strstr(nm, "qxt")) continue;
        const struct mach_header_64 *h = (const struct mach_header_64 *)_dyld_get_image_header(i);
        uintptr_t base = (uintptr_t)h;
        uintptr_t end = base;
        const struct load_command *lc = (const struct load_command *)((const char *)h + sizeof(struct mach_header_64));
        for (uint32_t k = 0; k < h->ncmds; k++) {
            if (lc->cmd == LC_SEGMENT_64) {
                const struct segment_command_64 *sg = (const struct segment_command_64 *)lc;
                uintptr_t e = base + (uintptr_t)(sg->vmaddr + sg->vmsize);
                if (e > end) end = e;
            }
            lc = (const struct load_command *)((const char *)lc + lc->cmdsize);
        }
        *baseOut = base; *endOut = end;
        return 1;
    }
    return 0;
}

#pragma mark - CC_SHA256 插桩

static unsigned char *z_cc_sha256(const void *data, uint32_t len, unsigned char *md) {
    qz_sha s; uint8_t out[32];
    qz_sha_init(&s);
    qz_sha_upd(&s, (const uint8_t *)data, len);
    qz_sha_fin(&s, out);

    uintptr_t base = 0, end = 0;
    BOOL has = QZFindQXT(&base, &end);
    uintptr_t p = (uintptr_t)data;
    BOOL inText = has && p >= base && p < end;

    char hex[65];
    for (int i = 0; i < 32; i++) snprintf(hex + i * 2, 3, "%02x", out[i]);

    if (inText) {
        QZAdd(@"[HASH-TEXT] off=0x%lx len=%u\n  %s", (unsigned long)(p - base), len, hex);
    } else if (len >= 64) {
        QZAdd(@"[HASH] ptr=%p len=%u\n  %s", (void *)p, len, hex);
    }
    if (md) memcpy(md, out, 32);
    return md;
}

#define QZ_INTERPOSE(repl, orig) \
    __attribute__((used)) static struct { const void *r; const void *o; } \
    _qz_ip_##orig __attribute__((section("__DATA,__interpose"))) = \
        { (const void *)(unsigned long)&repl, (const void *)(unsigned long)&orig };

QZ_INTERPOSE(z_cc_sha256, CC_SHA256)

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        // 自检：确保我们的 SHA256 是对的，否则会破坏 App 自己的哈希
        static const char *abc = "abc";
        unsigned char d[32];
        z_cc_sha256(abc, 3, d);
        char hex[65];
        for (int i = 0; i < 32; i++) snprintf(hex + i * 2, 3, "%02x", d[i]);
        BOOL ok = (strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);
        QZAdd(@"QZ19 sha256_selftest=%s", ok ? "PASS" : "FAIL");
        if (!ok) return;
    }
}
