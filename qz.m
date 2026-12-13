// ===== qz.m  v77  (2026-12-13) =====
// 一次把"授权验证"相关的信息全抓到剪贴板：
//   1) NSUserDefaults 里所有和授权/菜单/到期有关的键（全量键名也会列一遍，短的）
//   2) 钥匙串内容（用 dlopen 取 Security，避免链接依赖）
//   3) 所有 NSURLSession 请求/响应（授权接口一定在里面）
//   4) 每个弹窗的标题/正文 + kuni 偏移调用栈
// 首行日志应为：QZ77 ctor
// ===================================

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <string.h>
#import <dispatch/dispatch.h>

static NSMutableString *gLog = nil;
static void QZClip(void);
static void QZAdd(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    if (!gLog) gLog = [NSMutableString new];
    [gLog appendString:s]; [gLog appendString:@"\n"];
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
    uintptr_t base = QZImg("kuni");
    NSArray *a = [NSThread callStackReturnAddresses];
    NSMutableString *s = [NSMutableString string];
    NSUInteger n = a.count < 10 ? a.count : 10;
    for (NSUInteger i = 0; i < n; i++) {
        unsigned long long v = [a[i] unsignedLongLongValue] & 0xFFFFFFFFFFULL;
        if (base && v > base && v < base + 0x800000) [s appendFormat:@"kuni+0x%llx ", v - base];
    }
    return s;
}

#pragma mark - 1. UserDefaults

static void QZDumpDefaults(void) {
    @autoreleasepool {
        NSDictionary *d = [[NSUserDefaults standardUserDefaults] dictionaryRepresentation];
        NSMutableString *hit = [NSMutableString stringWithString:@"=== 授权相关键 ==="];
        NSMutableString *all = [NSMutableString stringWithString:@"=== 全部键名 ==="];
        for (id k in d) {
            if (![k isKindOfClass:[NSString class]]) continue;
            NSString *lk = [(NSString *)k lowercaseString];
            BOOL want = [lk containsString:@"licen"] || [lk containsString:@"menu"] ||
                        [lk containsString:@"unlock"] || [lk containsString:@"expire"] ||
                        [lk containsString:@"vip"] || [lk containsString:@"auth"] ||
                        [lk containsString:@"card"] || [lk containsString:@"token"] ||
                        [lk hasPrefix:@"jh."] || [lk hasPrefix:@"tb."] || [lk hasPrefix:@"rf."];
            if (want) [hit appendFormat:@"\n  %@ = %@", k, d[k]];
            if ([(NSString *)k length] < 40) [all appendFormat:@" %@", k];
        }
        QZAdd(@"%@", hit);
        QZAdd(@"%@", all);
    }
}

#pragma mark - 2. 钥匙串（dlopen，避免链接 Security）

typedef OSStatus (*SecCopyMatchingFn)(CFDictionaryRef, CFTypeRef *);

static void QZDumpKeychain(void) {
    void *h = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY);
    if (!h) { QZAdd(@"=== 钥匙串: dlopen 失败 ==="); return; }
    SecCopyMatchingFn copyM = (SecCopyMatchingFn)dlsym(h, "SecItemCopyMatching");
    CFStringRef *pClass = (CFStringRef *)dlsym(h, "kSecClass");
    CFStringRef *pAttr  = (CFStringRef *)dlsym(h, "kSecAttrService");
    CFStringRef *pAcct  = (CFStringRef *)dlsym(h, "kSecAttrAccount");
    CFStringRef *pData  = (CFStringRef *)dlsym(h, "kSecReturnData");
    CFStringRef *pAttrs = (CFStringRef *)dlsym(h, "kSecReturnAttributes");
    CFStringRef *pAll   = (CFStringRef *)dlsym(h, "kSecMatchLimit");
    CFStringRef *pAllV  = (CFStringRef *)dlsym(h, "kSecMatchLimitAll");
    CFStringRef *pGenPw = (CFStringRef *)dlsym(h, "kSecClassGenericPassword");
    if (!copyM || !pClass || !pGenPw) { QZAdd(@"=== 钥匙串: 符号缺失 ==="); return; }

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
            if ([dat isKindOfClass:[NSData class]]) {
                val = [[NSString alloc] initWithData:dat encoding:NSUTF8StringEncoding] ?: @"(bin)";
            } else if (dat) val = [dat description];
            QZAdd(@"  svc=%@ acc=%@ = %@", svc, acc, val);
        }
    }
    dlclose(h);
}

#pragma mark - 3. 网络

static IMP o_dtH;
static id z_dtH(id self, SEL _cmd, NSURLRequest *req, void (^h)(NSData *, NSURLResponse *, NSError *)) {
    NSString *body = @"";
    if (req.HTTPBody.length) {
        NSString *b = [[NSString alloc] initWithData:req.HTTPBody encoding:NSUTF8StringEncoding];
        body = b ?: [NSString stringWithFormat:@"(bin %lu)", (unsigned long)req.HTTPBody.length];
    }
    QZAdd(@"[HTTP] %@ %@ %@", req.HTTPMethod, req.URL.absoluteString,
          body.length > 300 ? [body substringToIndex:300] : body);
    void (^wrap)(NSData *, NSURLResponse *, NSError *) = ^(NSData *d, NSURLResponse *r, NSError *e) {
        if (d.length) {
            NSString *s = [[NSString alloc] initWithData:[d subdataWithRange:NSMakeRange(0, MIN(d.length, 600))]
                                                encoding:NSUTF8StringEncoding];
            QZAdd(@"[RESP] %@ -> %@", r.URL.absoluteString, s ?: @"(bin)");
        }
        if (h) h(d, r, e);
    };
    return ((id (*)(id, SEL, NSURLRequest *, id))o_dtH)(self, _cmd, req, wrap);
}

#pragma mark - 4. 弹窗

static IMP o_alert;
static id z_alert(id self, SEL _cmd, NSString *t, NSString *m, NSInteger st) {
    QZAdd(@"[ALERT] %@ | %@  BT: %@", t, m, QZBT());
    return ((id (*)(id, SEL, NSString *, NSString *, NSInteger))o_alert)(self, _cmd, t, m, st);
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZAdd(@"QZ77 ctor");
        QZAdd(@"kuni base=0x%lx", (unsigned long)QZImg("kuni"));

        Method m = class_getInstanceMethod(NSClassFromString(@"NSURLSession"),
                                           @selector(dataTaskWithRequest:completionHandler:));
        if (m) { o_dtH = method_getImplementation(m); method_setImplementation(m, (IMP)z_dtH); }
        Method a = class_getClassMethod(NSClassFromString(@"UIAlertController"),
                                        @selector(alertControllerWithTitle:message:preferredStyle:));
        if (a) { o_alert = method_getImplementation(a); method_setImplementation(a, (IMP)z_alert); }

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(6 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            @autoreleasepool { QZDumpDefaults(); QZDumpKeychain(); }
        });
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(20 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ @autoreleasepool { QZDumpDefaults(); } });
    }
}
