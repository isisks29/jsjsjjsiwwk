// qz.m v15 —— 抓裸 socket 流量（不再依赖 dlsym）+ 保留 JSON hook
//
// 事实：卡密验证走的是自建 HTTP（裸 socket），既不经过 NSURLSession 也不经过
// NSJSONSerialization，所以 v13/v14 里一条卡密报文都看不到。
//
// v12 想 hook recv/send 但 hooks=0 —— dlopen+dlsym 在这条路上拿不到真实函数。
// v15 不再解析符号：直接用 syscall(SYS_recvfrom/SYS_sendto) 自己实现，
// 这样既不需要"原函数"，也不会自我递归。
//
// 编译：
//   xcrun --sdk iphoneos clang -arch arm64 -dynamiclib -O0 -g0 -mios-version-min=13.0 \
//     -framework Foundation -framework UIKit -fobjc-arc -o qz.dylib qz.m

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <sys/socket.h>
#import <sys/syscall.h>
#import <unistd.h>
#import <pthread.h>
#import <dispatch/dispatch.h>
#import <string.h>
#import <stdio.h>

static NSMutableString *gLog = nil;
static NSString *gDocDir = nil;
static BOOL gBusy = NO;

/* ---------------- 通用日志 ---------------- */

static void QZAdd(NSString *fmt, ...) {
    if (gBusy) return;
    gBusy = YES;
    @try {
        va_list ap; va_start(ap, fmt);
        NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
        va_end(ap);
        if (!gLog) gLog = [NSMutableString new];
        if (gLog.length < 300000) {
            [gLog appendString:s];
            [gLog appendString:@"\n"];
        }
    } @catch (NSException *e) { }
    gBusy = NO;
}

static void QZSetClip(NSString *s) {
    if (!s) return;
    if ([NSThread isMainThread]) {
        @try { [UIPasteboard generalPasteboard].string = s; } @catch (NSException *e) { }
    } else {
        dispatch_async(dispatch_get_main_queue(), ^{
            @try { [UIPasteboard generalPasteboard].string = s; } @catch (NSException *e) { }
        });
    }
}

static void QZDump(NSString *tag) {
    gBusy = YES;
    NSMutableString *all = [NSMutableString string];
    [all appendFormat:@"QZ15 %@ len=%lu\n", tag, (unsigned long)(gLog ? gLog.length : 0)];
    [all appendString:gLog ?: @"(empty)"];
    gBusy = NO;
    QZSetClip(all);
    if (!gDocDir) gDocDir = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    @try { [all writeToFile:[gDocDir stringByAppendingPathComponent:@"qz_tcp.txt"]
                 atomically:YES encoding:NSUTF8StringEncoding error:nil]; } @catch (NSException *e) { }
}

/* ---------------- 裸 socket 抓包 ---------------- */

#ifdef SYS_recvfrom
#define QZ_HAVE_SOCK 1
#endif

#ifdef QZ_HAVE_SOCK
static __thread int gIn = 0;

static BOOL QZInteresting(const unsigned char *p, size_t n) {
    size_t lim = n < 4096 ? n : 4096;
    for (size_t i = 0; i + 4 < lim; i++) {
        if (!memcmp(p + i, "HTTP", 4)) return YES;
        if (!memcmp(p + i, "POST", 4)) return YES;
        if (!memcmp(p + i, "GET ", 4)) return YES;
    }
    for (size_t i = 0; i < lim; i++) if (p[i] == '{') return YES;
    return NO;
}

static int gSockCount = 0;

static void QZSockLog(const char *dir, int fd, const void *buf, size_t n) {
    if (n == 0 || n > 65536) return;
    if (gSockCount > 300) return;
    const unsigned char *p = (const unsigned char *)buf;

    if (QZInteresting(p, n)) {
        gSockCount++;
        size_t keep = n < 2048 ? n : 2048;
        NSString *s = [[NSString alloc] initWithBytes:p length:keep encoding:NSUTF8StringEncoding];
        if (!s) s = [[NSString alloc] initWithBytes:p length:keep encoding:NSISOLatin1StringEncoding];
        QZAdd(@"[%s fd=%d len=%zu]\n%@", dir, fd, n, s ?: @"(decode fail)");
        return;
    }

    // 不是明文 HTTP 也要记一笔（先看 32 字节十六进制，判断是不是 TLS）
    if (gSockCount < 120) {
        gSockCount++;
        NSMutableString *h = [NSMutableString string];
        size_t keep = n < 32 ? n : 32;
        for (size_t i = 0; i < keep; i++) [h appendFormat:@"%02x", p[i]];
        QZAdd(@"[%s fd=%d len=%zu HEX] %@", dir, fd, n, h);
    }
}

static ssize_t z_recv(int fd, void *buf, size_t len, int flags) {
    if (gIn) return (ssize_t)syscall(SYS_recvfrom, fd, buf, len, flags, 0, 0);
    gIn = 1;
    ssize_t n = (ssize_t)syscall(SYS_recvfrom, fd, buf, len, flags, 0, 0);
    gIn = 0;
    if (n > 0) @autoreleasepool { QZSockLog("RESP", fd, buf, (size_t)n); }
    return n;
}

static ssize_t z_send(int fd, const void *buf, size_t len, int flags) {
    if (gIn) return (ssize_t)syscall(SYS_sendto, fd, buf, len, flags, 0, 0);
    gIn = 1;
    if (len > 0) @autoreleasepool { QZSockLog("REQ", fd, buf, len); }
    ssize_t n = (ssize_t)syscall(SYS_sendto, fd, buf, len, flags, 0, 0);
    gIn = 0;
    return n;
}

#define QZ_INTERPOSE(repl, orig) \
    __attribute__((used)) static struct { const void *r; const void *o; } \
    _qz_ip_##orig __attribute__((section("__DATA,__interpose"))) = \
        { (const void *)(unsigned long)&repl, (const void *)(unsigned long)&orig };

static ssize_t z_recvfrom(int fd, void *buf, size_t len, int flags, struct sockaddr *a, socklen_t *al) {
    ssize_t n = (ssize_t)syscall(SYS_recvfrom, fd, buf, len, flags, a, al);
    if (n > 0) @autoreleasepool { QZSockLog("RESP4", fd, buf, (size_t)n); }
    return n;
}
static ssize_t z_sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *a, socklen_t al) {
    if (len > 0) @autoreleasepool { QZSockLog("REQ4", fd, buf, len); }
    return (ssize_t)syscall(SYS_sendto, fd, buf, len, flags, a, al);
}

QZ_INTERPOSE(z_recv, recv)
QZ_INTERPOSE(z_send, send)
QZ_INTERPOSE(z_recvfrom, recvfrom)
QZ_INTERPOSE(z_sendto, sendto)
#endif

/* ---------------- JSON / URLSession（保留，作旁证） ---------------- */

static IMP o_jsonData, o_dataTaskH;

static id z_jsonData(id self, SEL _cmd, NSData *data, NSUInteger opt, NSError **err) {
    @try {
        NSUInteger n = data.length > 2048 ? 2048 : data.length;
        NSString *t = [[NSString alloc] initWithData:[data subdataWithRange:NSMakeRange(0, n)]
                                            encoding:NSUTF8StringEncoding];
        QZAdd(@"[JSON %lu] %@", (unsigned long)data.length, t ?: @"?");
    } @catch (NSException *e) { }
    return ((id (*)(id, SEL, NSData *, NSUInteger, NSError **))o_jsonData)(self, _cmd, data, opt, err);
}

static id z_dataTaskH(id self, SEL _cmd, NSURLRequest *req, id handler) {
    @try { QZAdd(@"[REQ] %@ %@", req.HTTPMethod, req.URL.absoluteString); } @catch (NSException *e) { }
    return ((id (*)(id, SEL, NSURLRequest *, id))o_dataTaskH)(self, _cmd, req, handler);
}

static void QZSwz(Class c, SEL sel, IMP imp, IMP *orig, BOOL cls) {
    if (!c) return;
    Method m = cls ? class_getClassMethod(c, sel) : class_getInstanceMethod(c, sel);
    if (!m) return;
    *orig = method_getImplementation(m);
    method_setImplementation(m, imp);
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        Class J = NSClassFromString(@"NSJSONSerialization");
        QZSwz(J, @selector(JSONObjectWithData:options:error:), (IMP)z_jsonData, &o_jsonData, YES);
        Class S = NSClassFromString(@"NSURLSession");
        QZSwz(S, @selector(dataTaskWithRequest:completionHandler:), (IMP)z_dataTaskH, &o_dataTaskH, NO);

#ifdef QZ_HAVE_SOCK
        QZAdd(@"QZ15 ctor sock=ON json=%d", o_jsonData != NULL);
#else
        QZAdd(@"QZ15 ctor sock=OFF(SYS_recvfrom undefined) json=%d", o_jsonData != NULL);
#endif

        double marks[] = {5.0, 10.0, 20.0, 35.0, 50.0, 70.0, 100.0};
        for (int i = 0; i < 7; i++) {
            double t = marks[i];
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(t * NSEC_PER_SEC)),
                           dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
                @autoreleasepool { QZDump([NSString stringWithFormat:@"t=%.0fs", t]); }
            });
        }
    }
}
