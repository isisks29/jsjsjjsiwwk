// qz.m v27 —— "正确卡密"全量取证版
//
// 你要输真卡的那一次，这一版会把沿途所有关键信息一次收齐：
//   1. socket 报文（明文直接显示，密文给十六进制）
//   2. 钥匙串读写（实例方法 + 类方法都挂）
//   3. 每一个 UIAlert 的标题/正文 + 调用栈（成功提示、公告之类）
//   4. 每个 addSubview + 可疑类（_0x 前缀 / MTK / Metal）的调用栈 ← 面板创建点
//   5. 每 5 秒一次的视图树快照 + 心跳（防止崩了什么都留不下）
//
// 全部是 ObjC 方法交换 + socket 符号插桩，不碰任何代码页，
// 不会触发加固壳的完整性校验。
//
// 编译：
//   xcrun --sdk iphoneos clang -arch arm64 -dynamiclib -O0 -g0 -mios-version-min=13.0 \
//     -framework Foundation -framework UIKit -framework Security -fobjc-arc -o qz.dylib qz.m

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <sys/socket.h>
#import <sys/syscall.h>
#import <unistd.h>
#import <dispatch/dispatch.h>
#import <string.h>
#import <stdio.h>

static NSMutableString *gLog = nil;
static BOOL gBusy = NO;
static NSString *gDocDir = nil;

static void QZClip(NSString *s) {
    if (!s) return;
    @try { [UIPasteboard generalPasteboard].string = s; } @catch (NSException *e) { }
}

static void QZAdd(NSString *fmt, ...) {
    if (gBusy) return;
    gBusy = YES;
    @try {
        va_list ap; va_start(ap, fmt);
        NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
        va_end(ap);
        if (!gLog) gLog = [NSMutableString new];
        if (gLog.length < 300000) { [gLog appendString:s]; [gLog appendString:@"\n"]; }
    } @catch (NSException *e) { }
    gBusy = NO;
}

static uintptr_t QZBase(void) {
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (nm && strstr(nm, "qxt")) return (uintptr_t)_dyld_get_image_header(i);
    }
    return 0;
}

static NSString *QZBT(void) {
    uintptr_t base = QZBase();
    NSArray *a = [NSThread callStackReturnAddresses];
    NSMutableString *s = [NSMutableString string];
    NSUInteger n = a.count < 18 ? a.count : 18;
    for (NSUInteger i = 0; i < n; i++) {
        unsigned long long v = [a[i] unsignedLongLongValue] & 0xFFFFFFFFFFULL;
        if (base && v > base && v < base + 0x2000000)
            [s appendFormat:@"qxt+0x%llx ", v - base];
        else
            [s appendFormat:@"%llx ", v];
    }
    return s;
}

#pragma mark - 1. socket

#ifdef SYS_recvfrom
#define QZ_SOCK 1
#endif

#ifdef QZ_SOCK
static int gSockCount = 0;

static BOOL QZInteresting(const unsigned char *p, size_t n) {
    size_t lim = n < 4096 ? n : 4096;
    for (size_t i = 0; i + 4 < lim; i++)
        if (!memcmp(p + i, "HTTP", 4) || !memcmp(p + i, "POST", 4) || !memcmp(p + i, "GET ", 4)) return YES;
    for (size_t i = 0; i < lim; i++) if (p[i] == '{') return YES;
    return NO;
}

static void QZSockLog(const char *dir, int fd, const void *buf, size_t n) {
    if (n == 0 || n > 65536 || gSockCount > 300) return;
    const unsigned char *p = (const unsigned char *)buf;
    if (QZInteresting(p, n)) {
        gSockCount++;
        size_t keep = n < 1024 ? n : 1024;
        NSString *s = [[NSString alloc] initWithBytes:p length:keep encoding:NSUTF8StringEncoding];
        if (!s) s = [[NSString alloc] initWithBytes:p length:keep encoding:NSISOLatin1StringEncoding];
        QZAdd(@"[%s fd=%d len=%zu]\n%@", dir, fd, n, s ?: @"(bin)");
        return;
    }
    if (gSockCount < 150) {
        gSockCount++;
        NSMutableString *h = [NSMutableString string];
        size_t keep = n < 32 ? n : 32;
        for (size_t i = 0; i < keep; i++) [h appendFormat:@"%02x", p[i]];
        QZAdd(@"[%s fd=%d len=%zu HEX] %@", dir, fd, n, h);
    }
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

#define QZ_INTERPOSE(repl, orig) \
    __attribute__((used)) static struct { const void *r; const void *o; } \
    _qz_ip_##orig __attribute__((section("__DATA,__interpose"))) = \
        { (const void *)(unsigned long)&repl, (const void *)(unsigned long)&orig };

QZ_INTERPOSE(z_recv, recv)
QZ_INTERPOSE(z_send, send)
QZ_INTERPOSE(z_recvfrom, recvfrom)
QZ_INTERPOSE(z_sendto, sendto)
#endif

#pragma mark - 2. 钥匙串

static IMP o_save, o_fetch, o_setPwd, o_clsSetPwd, o_clsPwd;

static BOOL z_save(id self, SEL _cmd, id *err) {
    @try { QZAdd(@"[KC.save] svc=%@ acc=%@ pwd=%@",
                 [self valueForKey:@"service"], [self valueForKey:@"account"], [self valueForKey:@"password"]); }
    @catch (NSException *e) { }
    BOOL r = ((BOOL (*)(id, SEL, id *))o_save)(self, _cmd, err);
    return r;
}
static BOOL z_fetch(id self, SEL _cmd, id *err) {
    @try { QZAdd(@"[KC.fetch] svc=%@ acc=%@",
                 [self valueForKey:@"service"], [self valueForKey:@"account"]); }
    @catch (NSException *e) { }
    BOOL r = ((BOOL (*)(id, SEL, id *))o_fetch)(self, _cmd, err);
    @try { if (r) QZAdd(@"[KC.fetch] => %@", [self valueForKey:@"password"]); } @catch (NSException *e) { }
    return r;
}
static void z_setPwd(id self, SEL _cmd, id pwd, id svc, id acc) {
    QZAdd(@"[KC.set] pwd=%@ svc=%@ acc=%@", pwd, svc, acc);
    ((void (*)(id, SEL, id, id, id))o_setPwd)(self, _cmd, pwd, svc, acc);
}
static BOOL z_clsSetPwd(id self, SEL _cmd, id pwd, id svc, id acc, id *err) {
    QZAdd(@"[KC.set+] pwd=%@ svc=%@ acc=%@", pwd, svc, acc);
    return ((BOOL (*)(id, SEL, id, id, id, id *))o_clsSetPwd)(self, _cmd, pwd, svc, acc, err);
}
static id z_clsPwd(id self, SEL _cmd, id svc, id acc, id *err) {
    id r = ((id (*)(id, SEL, id, id, id *))o_clsPwd)(self, _cmd, svc, acc, err);
    QZAdd(@"[KC.get+] svc=%@ acc=%@ => %@", svc, acc, r);
    return r;
}

static void QZInstallKC(void) {
    int n = objc_getClassList(NULL, 0);
    if (n <= 0) return;
    Class *buf = (Class *)malloc(sizeof(Class) * n);
    if (!buf) return;
    objc_getClassList(buf, n);
    for (int i = 0; i < n; i++) {
        Class c = buf[i];
        const char *nm = class_getName(c);
        if (!nm || strncmp(nm, "_0x", 3) != 0) continue;
        Method ms = class_getInstanceMethod(c, @selector(save:));
        Method mf = class_getInstanceMethod(c, @selector(fetch:));
        if (!ms || !mf) continue;
        o_save = method_getImplementation(ms);  method_setImplementation(ms, (IMP)z_save);
        o_fetch = method_getImplementation(mf); method_setImplementation(mf, (IMP)z_fetch);
        Method m2 = class_getInstanceMethod(c, @selector(setPassword:forService:account:));
        if (m2) { o_setPwd = method_getImplementation(m2); method_setImplementation(m2, (IMP)z_setPwd); }
        Method m3 = class_getClassMethod(c, @selector(setPassword:forService:account:error:));
        if (m3) { o_clsSetPwd = method_getImplementation(m3); method_setImplementation(m3, (IMP)z_clsSetPwd); }
        Method m4 = class_getClassMethod(c, @selector(passwordForService:account:error:));
        if (m4) { o_clsPwd = method_getImplementation(m4); method_setImplementation(m4, (IMP)z_clsPwd); }
        QZAdd(@"[KC] hooked %s", nm);
        break;
    }
    free(buf);
}

#pragma mark - 3. 弹窗 + 4. 视图

static IMP o_alert, o_add;

static id z_alert(id self, SEL _cmd, NSString *title, NSString *msg, NSInteger style) {
    QZAdd(@"[ALERT] %@ | %@\n  BT: %@", title, msg, QZBT());
    return ((id (*)(id, SEL, NSString *, NSString *, NSInteger))o_alert)(self, _cmd, title, msg, style);
}

static void z_add(id self, SEL _cmd, UIView *v) {
    @try {
        NSString *cn = NSStringFromClass([v class]);
        if ([cn hasPrefix:@"_0x"] || [cn containsString:@"MTK"] || [cn containsString:@"Metal"]) {
            QZAdd(@"[!!!PANEL] %@\n  BT: %@", cn, QZBT());
        }
    } @catch (NSException *e) { }
    ((void (*)(id, SEL, UIView *))o_add)(self, _cmd, v);
}

static void QZSwz(Class c, SEL sel, IMP imp, IMP *orig, BOOL cls) {
    if (!c) return;
    Method m = cls ? class_getClassMethod(c, sel) : class_getInstanceMethod(c, sel);
    if (!m) return;
    *orig = method_getImplementation(m);
    method_setImplementation(m, imp);
}

#pragma mark - 可写段快照比对

typedef struct { uintptr_t addr; size_t size; unsigned char *snap; } QZSeg;
static QZSeg gSegs[8];
static int gSegN = 0;

static void QZSnap(void) {
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (!nm || !strstr(nm, "qxt")) continue;
        const struct mach_header_64 *h = (const struct mach_header_64 *)_dyld_get_image_header(i);
        uintptr_t base = (uintptr_t)h;
        const struct load_command *lc = (const struct load_command *)((const char *)h + sizeof(struct mach_header_64));
        for (uint32_t k = 0; k < h->ncmds && gSegN < 8; k++) {
            if (lc->cmd == LC_SEGMENT_64) {
                const struct segment_command_64 *sg = (const struct segment_command_64 *)lc;
                if ((sg->initprot & VM_PROT_WRITE) && sg->filesize > 0 && sg->vmsize < (8u << 20)) {
                    uintptr_t addr = base + (uintptr_t)sg->vmaddr;
                    size_t sz = (size_t)sg->vmsize;
                    unsigned char *buf = malloc(sz);
                    if (buf) {
                        memcpy(buf, (void *)addr, sz);
                        gSegs[gSegN].addr = addr;
                        gSegs[gSegN].size = sz;
                        gSegs[gSegN].snap = buf;
                        gSegN++;
                    }
                }
            }
            lc = (const struct load_command *)((const char *)lc + lc->cmdsize);
        }
        break;
    }
    QZAdd(@"[SNAP] 段数=%d", gSegN);
}

static void QZDiff(void) {
    uintptr_t base = QZBase();
    int shown = 0;
    for (int s = 0; s < gSegN && shown < 80; s++) {
        unsigned char *cur = (unsigned char *)gSegs[s].addr;
        unsigned char *old = gSegs[s].snap;
        size_t n = gSegs[s].size;
        for (size_t off = 0; off + 4 <= n && shown < 80; off += 4) {
            uint32_t a = *(uint32_t *)(old + off);
            uint32_t b = *(uint32_t *)(cur + off);
            if (a == b) continue;
            // 只看"标志型"变化：0->非0，或两边都是小整数
            BOOL interesting = (a == 0 && b != 0 && b <= 0xFFFF) || (a <= 0xFF && b <= 0xFF);
            if (!interesting) continue;
            QZAdd(@"[DIFF] qxt+0x%lx  %08X -> %08X",
                  (unsigned long)(gSegs[s].addr + off - base), a, b);
            shown++;
        }
    }
    if (!shown) QZAdd(@"[DIFF] 没找到标志型变化");
}

#pragma mark - 清弹窗 / 显示悬浮球

static void QZFixView(UIView *v, int depth, NSMutableString *out) {
    if (!v || depth > 9) return;
    const char *cn = class_getName([v class]);
    if (cn && strncmp(cn, "_0x", 3) == 0) {
        BOOL changed = NO;
        if (v.hidden) { v.hidden = NO; changed = YES; }
        if (v.alpha < 1.0) { v.alpha = 1.0; changed = YES; }
        v.userInteractionEnabled = YES;
        if (changed) [out appendFormat:@"  fixed %s alpha=1 hidden=0\n", cn];
    }
    for (UIView *c in v.subviews) QZFixView(c, depth + 1, out);
}

static void QZForceUI(void) {
    @autoreleasepool {
        NSMutableString *msg = [NSMutableString string];
        UIApplication *app = [UIApplication sharedApplication];
        // 关掉卡密弹窗
        for (UIWindow *w in app.windows) {
            UIViewController *vc = w.rootViewController;
            if (vc.presentedViewController) {
                [msg appendFormat:@"  dismiss %@\n",
                 NSStringFromClass([vc.presentedViewController class])];
                [vc dismissViewControllerAnimated:NO completion:nil];
            }
        }
        // 把 _0x 视图（悬浮球/覆盖层）显示出来
        for (UIWindow *w in app.windows) QZFixView(w, 1, msg);
        if (msg.length) QZAdd(@"[FIX]\n%@", msg);
    }
}

#pragma mark - 视图树

static void QZWalk(UIView *v, int depth, NSMutableString *out) {
    if (!v || depth > 7) return;
    NSMutableString *pad = [NSMutableString string];
    for (int i = 0; i < depth; i++) [pad appendString:@"  "];
    CGRect f = v.frame;
    [out appendFormat:@"%@%@ %.0fx%.0f@%.0f,%.0f hidden=%d alpha=%.2f tag=%ld\n",
     pad, NSStringFromClass([v class]), f.size.width, f.size.height,
     f.origin.x, f.origin.y, (int)v.hidden, v.alpha, (long)v.tag];
    for (UIView *c in v.subviews) QZWalk(c, depth + 1, out);
}

static void QZDumpTree(NSString *tag) {
    @autoreleasepool {
        NSMutableString *out = [NSMutableString stringWithFormat:@"=== %@ ===\n", tag];
        UIApplication *app = [UIApplication sharedApplication];
        for (UIWindow *w in app.windows) {
            [out appendFormat:@"[WIN %@ level=%.0f hidden=%d]\n",
             NSStringFromClass([w class]), w.windowLevel, (int)w.hidden];
            QZWalk(w, 1, out);
        }
        QZAdd(@"%@", out);
    }
}

#pragma mark - 输出

static void QZDump(NSString *tag) {
    gBusy = YES;
    NSMutableString *all = [NSMutableString stringWithFormat:@"QZ27 %@\n", tag];
    [all appendString:gLog ?: @"(empty)"];
    gBusy = NO;
    QZClip(all);
    if (!gDocDir) gDocDir = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    @try { [all writeToFile:[gDocDir stringByAppendingPathComponent:@"qz_v27.txt"]
                 atomically:YES encoding:NSUTF8StringEncoding error:nil]; } @catch (NSException *e) { }
}

#pragma mark - 直接调用 UI 创建函数

#define QZ_UI_CREATOR 0x9c92a4UL   /* 真正的函数入口：调用栈里 0x9c84c8 是它的返回地址 */

static void QZCallCreator(void) {
    uintptr_t base = QZBase();
    if (!base) { QZAdd(@"[CALL] qxt 没找到"); return; }
    void (*fn)(void) = (void (*)(void))(base + QZ_UI_CREATOR);
    QZAdd(@"[CALL] 准备调用 qxt+0x%lx = %p", (unsigned long)QZ_UI_CREATOR, fn);
    @try { fn(); QZAdd(@"[CALL] 返回了"); }
    @catch (NSException *e) { QZAdd(@"[CALL] 异常 %@", e); }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        QZDumpTree(@"after-call");
        QZClip(gLog);
    });
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZAdd(@"QZ32 ctor qxt=0x%lx", (unsigned long)QZBase());
        QZSnap();
        QZInstallKC();
        Class AC = NSClassFromString(@"UIAlertController");
        QZSwz(AC, @selector(alertControllerWithTitle:message:preferredStyle:), (IMP)z_alert, &o_alert, YES);
        QZSwz([UIView class], @selector(addSubview:), (IMP)z_add, &o_add, NO);

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(25 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            @autoreleasepool { QZDiff(); QZClip(gLog); }
        });

        // 每 5 秒落一次，崩了也能保住前面的
        for (int i = 1; i <= 24; i++) {
            double t = i * 5.0;
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(t * NSEC_PER_SEC)),
                           dispatch_get_main_queue(), ^{
                @autoreleasepool {
                    QZForceUI();      /* UIKit 必须在主线程 */
                    QZDumpTree([NSString stringWithFormat:@"tree t=%.0fs", t]);
                    QZDump([NSString stringWithFormat:@"t=%.0fs", t]);
                }
            });
        }
    }
}
