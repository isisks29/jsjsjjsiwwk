// ===== qz.m  v89  (2026-12-19)  AUG.dylib · 只试 1 次，抓 CC_SHA256 / CCCrypt =====
// v82 的结果：只看到 "QZ82 ctor"，一条 [VERIFY] 都没有 → SecKeyVerifySignature
//            在"还没输入卡密"的时候根本没被调用。
// 所以这一版把整条链一次抓完：
//   1. SecKeyVerifySignature / SecKeyCreateWithData  interpose（调用即记录）
//   2. 所有 NSURLSession 请求 + 响应正文（授权接口）
//   3. NSJSONSerialization 解析结果
//   4. 每个 UIAlertController 的标题/正文 + AUG 偏移调用栈
//   5. 钥匙串全部条目（dlopen Security，不改链接参数）
//   6. NSUserDefaults 里授权相关键
// 编译：-framework Foundation -framework UIKit -framework Security
// 首行日志应为：QZ89 ctor
// ===================================

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <dlfcn.h>
#import <string.h>
#import <dispatch/dispatch.h>
#import <UIKit/UIPasteboard.h>
#import <sys/socket.h>
#import <sys/syscall.h>
#import <unistd.h>
#import <sys/uio.h>

static NSMutableString *gLog = nil;
static void QZClip(void);
static void QZAdd(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    if (!gLog) gLog = [NSMutableString new];
    if (gLog.length < 400000) { [gLog appendString:s]; [gLog appendString:@"\n"]; }
    QZClip();
}
static void QZClip(void) { @try { [UIPasteboard generalPasteboard].string = gLog; } @catch (NSException *e) {} }

static uintptr_t QZImg(const char *needle) {
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (nm && strcasestr(nm, needle)) return (uintptr_t)_dyld_get_image_header(i);
    }
    return 0;
}
static NSString *QZBT(void) {
    uintptr_t base = QZImg("AUG") ?: QZImg("aug");
    NSArray *a = [NSThread callStackReturnAddresses];
    NSMutableString *s = [NSMutableString string];
    NSUInteger n = a.count < 10 ? a.count : 10;
    for (NSUInteger i = 0; i < n; i++) {
        unsigned long long v = [a[i] unsignedLongLongValue] & 0xFFFFFFFFFFULL;
        if (base && v > base && v < base + 0x1500000) [s appendFormat:@"AUG+0x%llx ", v - base];
        else [s appendFormat:@"%llx ", v];
    }
    return s;
}

#pragma mark - 1. 验签

static int gV = 0;
static BOOL z_verify(SecKeyRef key, SecKeyAlgorithm alg, CFDataRef data, CFDataRef sig, CFErrorRef *err) {
    gV++;
    QZAdd(@"[VERIFY] #%d alg=%@ data=%lu sig=%lu -> YES", gV,
          alg ? (__bridge NSString *)alg : @"(nil)",
          (unsigned long)(data ? CFDataGetLength(data) : 0),
          (unsigned long)(sig ? CFDataGetLength(sig) : 0));
    if (err) *err = NULL;
    return YES;
}
#define QZ_IP(repl, orig) \
    __attribute__((used)) static struct { const void *r; const void *o; } \
    _qz_ip_##orig __attribute__((section("__DATA,__interpose"))) = \
        { (const void *)(unsigned long)&repl, (const void *)(unsigned long)&orig };
QZ_IP(z_verify, SecKeyVerifySignature)

#pragma mark - 1.5 socket 抓包（AUG 的授权走的是裸 socket，不走 NSURLSession）

#ifdef SYS_recvfrom
static int gSockCount = 0;

static void QZSockLog(const char *dir, int fd, const void *buf, size_t n) {
    if (n == 0 || n > 65536 || gSockCount > 120) return;
    const unsigned char *p = (const unsigned char *)buf;
    // 只记可疑的：明文 HTTP/JSON，或长度 8~400 的高熵二进制
    size_t lim = n < 512 ? n : 512, printable = 0;
    for (size_t i = 0; i < lim; i++) if (p[i] >= 0x20 && p[i] < 0x7f) printable++;
    BOOL httpish = (n >= 4) && (p[0] == 'H' || p[0] == 'G' || p[0] == 'P' || p[0] == '{');
    BOOL hent = (n >= 8 && n <= 400 && printable * 100 / lim < 40);
    if (!httpish && !hent) return;
    gSockCount++;
    size_t keep = n < 256 ? n : 256;
    NSMutableString *h = [NSMutableString string];
    for (size_t i = 0; i < keep; i++) [h appendFormat:@"%02x", p[i]];
    NSString *txt = [[NSString alloc] initWithBytes:p length:keep encoding:NSUTF8StringEncoding];
    (void)dir; (void)fd; (void)txt; (void)h;
}

static ssize_t z_recv(int fd, void *buf, size_t len, int flags) {
    ssize_t n = (ssize_t)syscall(SYS_recvfrom, fd, buf, len, flags, 0, 0);
    if (n > 0) @autoreleasepool { QZSockLog("RESP", fd, buf, (size_t)n); }
    return n;
}
static ssize_t z_send(int fd, const void *buf, size_t len, int flags) {
    if (len > 0) @autoreleasepool { QZSockLog("REQ", fd, buf, len); }
    return (ssize_t)syscall(SYS_sendto, fd, buf, len, flags, 0, 0);
}
static ssize_t z_recvfrom(int fd, void *buf, size_t len, int flags, struct sockaddr *a, socklen_t *al) {
    ssize_t n = (ssize_t)syscall(SYS_recvfrom, fd, buf, len, flags, a, al);
    if (n > 0) @autoreleasepool { QZSockLog("RESP4", fd, buf, (size_t)n); }
    return n;
}
static ssize_t z_sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *a, socklen_t al) {
    if (len > 0) @autoreleasepool { QZSockLog("REQ4", fd, buf, len); }
    return (ssize_t)syscall(SYS_sendto, fd, buf, len, flags, a, al);
}
static ssize_t z_read(int fd, void *buf, size_t len) {
    ssize_t n = (ssize_t)syscall(SYS_read, fd, buf, len);
    if (n > 0) @autoreleasepool { QZSockLog("READ", fd, buf, (size_t)n); }
    return n;
}

QZ_IP(z_recv, recv)
QZ_IP(z_read, read)
QZ_IP(z_send, send)
QZ_IP(z_recvfrom, recvfrom)
QZ_IP(z_sendto, sendto)
#endif

#pragma mark - 2. 网络

static IMP o_dtH, o_dt;
static id z_dtH(id self, SEL _cmd, NSURLRequest *req, void (^h)(NSData *, NSURLResponse *, NSError *)) {
    NSString *body = @"";
    if (req.HTTPBody.length) {
        NSString *b = [[NSString alloc] initWithData:req.HTTPBody encoding:NSUTF8StringEncoding];
        body = b ?: [NSString stringWithFormat:@"(bin %lu)", (unsigned long)req.HTTPBody.length];
    }
    (void)body;
    void (^wrap)(NSData *, NSURLResponse *, NSError *) = ^(NSData *d, NSURLResponse *r, NSError *e) {
        (void)d;
        if (e) QZAdd(@"[ERR] %@", e.localizedDescription);
        if (h) h(d, r, e);
    };
    return ((id (*)(id, SEL, NSURLRequest *, id))o_dtH)(self, _cmd, req, wrap);
}
static id z_dt(id self, SEL _cmd, NSURLRequest *req) {
    (void)req; return nil;
}

#pragma mark - 2.5 密码学钩子（卡密大概率被 hash 或加密）

#import <CommonCrypto/CommonCryptor.h>
#import <CommonCrypto/CommonDigest.h>
static int gHashN = 0, gCryptN = 0;

static NSString *QZHex(const void *p, size_t n) {
    const unsigned char *b = (const unsigned char *)p;
    NSMutableString *s = [NSMutableString string];
    size_t k = n < 64 ? n : 64;
    for (size_t i = 0; i < k; i++) [s appendFormat:@"%02x", b[i]];
    return s;
}

static unsigned char *z_sha256(const void *data, CC_LONG len, unsigned char *md) {
    typedef unsigned char *(*Fn)(const void *, CC_LONG, unsigned char *);
    static Fn real = NULL;
    if (!real) real = (Fn)dlsym(RTLD_DEFAULT, "CC_SHA256");
    gHashN++;
    NSString *hex = QZHex(data, len);
    unsigned char *r = real ? real(data, len, md) : md;
    QZAdd(@"[SHA256] #%d len=%u in=%s out=%s", gHashN, (unsigned)len,
          hex.UTF8String, md ? QZHex(md, 32).UTF8String : "-");
    return r;
}

static CCCryptorStatus z_cccrypt(CCOperation op, CCAlgorithm alg, CCOptions opt,
                                 const void *key, size_t keyLen, const void *iv,
                                 const void *in, size_t inLen, void *out, size_t outAvail, size_t *outMoved) {
    typedef CCCryptorStatus (*Fn)(CCOperation, CCAlgorithm, CCOptions, const void *, size_t,
                                  const void *, const void *, size_t, void *, size_t, size_t *);
    static Fn real = NULL;
    if (!real) real = (Fn)dlsym(RTLD_DEFAULT, "CCCrypt");
    gCryptN++;
    QZAdd(@"[CCCrypt] #%d op=%u alg=%u keyLen=%zu key=%s iv=%s inLen=%zu in=%s",
          gCryptN, (unsigned)op, (unsigned)alg, keyLen,
          key ? QZHex(key, keyLen).UTF8String : "-",
          iv ? QZHex(iv, 16).UTF8String : "-",
          inLen, in ? QZHex(in, inLen).UTF8String : "-");
    CCCryptorStatus r = real ? real(op, alg, opt, key, keyLen, iv, in, inLen, out, outAvail, outMoved) : -1;
    if (outMoved && *outMoved) QZAdd(@"[CCCrypt] out=%s", QZHex(out, *outMoved).UTF8String);
    return r;
}

QZ_IP(z_sha256, CC_SHA256)
QZ_IP(z_cccrypt, CCCrypt)

#pragma mark - 3. 弹窗

static IMP o_alert;
static __weak UIAlertController *gLastAlert = nil;
static id z_alert(id self, SEL _cmd, NSString *t, NSString *m, NSInteger st) {
    QZAdd(@"[ALERT] %@ | %@  BT: %@", t, m, QZBT());
    id r = ((id (*)(id, SEL, NSString *, NSString *, NSInteger))o_alert)(self, _cmd, t, m, st);
    if ([r isKindOfClass:[UIAlertController class]]) gLastAlert = (UIAlertController *)r;
    return r;
}

// 在弹窗的视图树里找 UITextField 和 UIButton
static void QZFindInView(UIView *v, UITextField **tf, UIButton **btn, NSString *btnTitle) {
    if (!v) return;
    if (!*tf && [v isKindOfClass:[UITextField class]]) *tf = (UITextField *)v;
    if (!*btn && [v isKindOfClass:[UIButton class]]) {
        UIButton *b = (UIButton *)v;
        NSString *t = [b titleForState:UIControlStateNormal];
        if (t.length && [t containsString:btnTitle]) *btn = b;
    }
    for (UIView *c in v.subviews) QZFindInView(c, tf, btn, btnTitle);
}

static int gProbeIdx = 0;
static NSArray *gCands = nil;

static UIAlertAction *QZAction(UIAlertController *a, NSString *contains, NSString *not) {
    NSArray *acts = nil;
    @try { acts = [a valueForKey:@"actions"]; } @catch (NSException *e) {}
    for (id act in acts) {
        NSString *t = nil;
        @try { t = [act title]; } @catch (NSException *e) {}
        if (![t isKindOfClass:[NSString class]]) continue;
        if (contains && ![t containsString:contains]) continue;
        if (not && [t containsString:not]) continue;
        return act;
    }
    return nil;
}

static void QZFire(UIAlertAction *act) {
    if (!act) return;
    id h = nil;
    @try { h = [act valueForKey:@"handler"]; } @catch (NSException *e) {}
    if (h) { @try { ((void (^)(id))h)(act); } @catch (NSException *e) {} }
}

static void QZProbeOnce(void) {
    UIAlertController *a = gLastAlert;
    if (!a || !a.view.window) return;
    NSString *title = a.title ?: @"";

    // 1) 失败提示 → 点掉它，让"请输入卡密"弹窗回来
    if ([title containsString:@"失败"] || [title containsString:@"无效"] || [title containsString:@"错误"]) {
        UIAlertAction *ok = QZAction(a, nil, nil);
        QZAdd(@"[PROBE] 关掉「%@」", title);
        QZFire(ok);
        return;
    }
    // 2) 授权验证弹窗 → 填候选
    if (![title containsString:@"授权"] && ![title containsString:@"卡密"]) return;

    if (!gCands) {
        gCands = @[@"11111111", /* 只试一个 */];
        if (0) gCands = @[@"11111111", @"AAAAAAAA", @"12345678", @"1234567890", @"aaaaaaaa",
                   @"AAAA-AAAA-AAAA-AAAA", @"A1B2C3D4", @"00000000", @"88888888", @"66666666",
                   @"1234567890123456", @"AAAAAAAAAAAAAAAA", @"1", @"12", @"123", @"1234",
                   @"12345", @"123456", @"1234567", @"A1B2C3D4E5F6G7H8"];
        QZAdd(@"=== 自动尝试卡密格式 (共 %lu 个) ===", (unsigned long)gCands.count);
    }
    if (gProbeIdx >= (int)gCands.count) return;

    UITextField *tf = nil; UIButton *btn = nil;
    QZFindInView(a.view, &tf, &btn, @"");
    if (!tf) { QZAdd(@"[PROBE] 找不到输入框"); return; }
    if (gProbeIdx == 0) QZAdd(@"[PROBE] placeholder=%@ len=%lu", tf.placeholder ?: @"(nil)",
                              (unsigned long)(tf.text ? tf.text.length : 0));

    NSString *cand = gCands[gProbeIdx++];
    tf.text = cand;
    UIAlertAction *v = QZAction(a, @"验证", @"复制");
    if (!v) { QZAdd(@"[PROBE] 没找到「验证」action"); return; }
    NSString *vt = nil; @try { vt = [v title]; } @catch (NSException *e) {}
    QZAdd(@"[PROBE] #%d '%@' 点「%@」", gProbeIdx, cand, vt ?: @"?");
    QZFire(v);
}

#pragma mark - 4. 钥匙串 / 默认值

static void QZDumpKeychain(void) {
    void *h = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY);
    if (!h) return;
    OSStatus (*copyM)(CFDictionaryRef, CFTypeRef *) = (OSStatus (*)(CFDictionaryRef, CFTypeRef *))dlsym(h, "SecItemCopyMatching");
    CFStringRef *pClass = (CFStringRef *)dlsym(h, "kSecClass");
    CFStringRef *pAttr  = (CFStringRef *)dlsym(h, "kSecAttrService");
    CFStringRef *pAcct  = (CFStringRef *)dlsym(h, "kSecAttrAccount");
    CFStringRef *pData  = (CFStringRef *)dlsym(h, "kSecReturnData");
    CFStringRef *pAttrs = (CFStringRef *)dlsym(h, "kSecReturnAttributes");
    CFStringRef *pAll   = (CFStringRef *)dlsym(h, "kSecMatchLimit");
    CFStringRef *pAllV  = (CFStringRef *)dlsym(h, "kSecMatchLimitAll");
    CFStringRef *pGenPw = (CFStringRef *)dlsym(h, "kSecClassGenericPassword");
    if (!copyM || !pClass || !pGenPw) return;
    NSMutableDictionary *q = [NSMutableDictionary dictionary];
    q[(__bridge id)*pClass] = (__bridge id)*pGenPw;
    if (pAttrs) q[(__bridge id)*pAttrs] = @YES;
    if (pData)  q[(__bridge id)*pData]  = @YES;
    if (pAll && pAllV) q[(__bridge id)*pAll] = (__bridge id)*pAllV;
    CFTypeRef res = NULL;
    OSStatus st = copyM((__bridge CFDictionaryRef)q, &res);
    QZAdd(@"=== 钥匙串 status=%d ===", (int)st);
    if (st == 0 && res) {
        NSArray *items = (__bridge_transfer NSArray *)res;
        for (NSDictionary *it in items) {
            if (![it isKindOfClass:[NSDictionary class]]) continue;
            id svc = pAttr ? it[(__bridge id)*pAttr] : nil;
            id acc = pAcct ? it[(__bridge id)*pAcct] : nil;
            id dat = it[(__bridge id)*pData];
            NSString *val = @"";
            if ([dat isKindOfClass:[NSData class]])
                val = [[NSString alloc] initWithData:dat encoding:NSUTF8StringEncoding] ?: @"(bin)";
            QZAdd(@"  svc=%@ acc=%@ = %@", svc, acc, val);
        }
    }
    dlclose(h);
}

static void QZDumpDefaults(void) {
    NSDictionary *d = [[NSUserDefaults standardUserDefaults] dictionaryRepresentation];
    NSMutableString *hit = [NSMutableString stringWithString:@"=== 授权相关键 ==="];
    for (id k in d) {
        if (![k isKindOfClass:[NSString class]]) continue;
        NSString *lk = [(NSString *)k lowercaseString];
        if ([lk containsString:@"licen"] || [lk containsString:@"menu"] || [lk containsString:@"unlock"] ||
            [lk containsString:@"expire"] || [lk containsString:@"auth"] || [lk containsString:@"card"] ||
            [lk containsString:@"token"] || [lk containsString:@"vip"] || [lk containsString:@"aug"])
            [hit appendFormat:@"\n  %@ = %@", k, d[k]];
    }
    QZAdd(@"%@", hit);
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZAdd(@"QZ89 ctor  AUG=0x%lx", (unsigned long)QZImg("AUG"));

        // HTTP/socket 采集已关闭（本地验证，用不上，还撑长日志）
        Method a = class_getClassMethod(NSClassFromString(@"UIAlertController"),
                                        @selector(alertControllerWithTitle:message:preferredStyle:));
        if (a) { o_alert = method_getImplementation(a); method_setImplementation(a, (IMP)z_alert); }

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ @autoreleasepool { QZDumpDefaults(); QZDumpKeychain(); } });
        for (int i = 0; i < 3; i++) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)((5 + i * 1.5) * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{ @autoreleasepool { QZProbeOnce(); } });
        }

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(40 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ @autoreleasepool { QZDumpDefaults(); QZDumpKeychain(); QZClip(); } });
    }
}
