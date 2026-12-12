// qz.m v11 —— 放弃改代码，改成"看流量 + 改响应"
//
// 前 10 版证明了一件事：只要动 qxt 的 __TEXT（不管是磁盘上还是内存里），
// 未越狱设备都会以代码签名问题把进程杀掉，而且不留任何用户态痕迹。
//
// v11 换路线，完全不动任何代码页：
//   1) interpose send/recv，把 球球 → 服务器 / 服务器 → 球球 的报文抓下来
//   2) 顺便把 abort_with_payload / os_crash / task_terminate 也拦掉（有的壳走这条）
// 用【原版 qxt】跑，卡密验证时就能看到真实的请求和响应，
// 下一步就能照着伪造一个"成功"响应（还是不改代码，只在 recv 里改内存）。
//
// 编译：
//   xcrun --sdk iphoneos clang -arch arm64 -dynamiclib -O0 -g0 -mios-version-min=13.0 \
//     -framework Foundation -framework UIKit -framework Security -fobjc-arc -o qz.dylib qz.m

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>
#import <dlfcn.h>
#import <sys/socket.h>
#import <unistd.h>
#import <dispatch/dispatch.h>
#import <string.h>

static NSMutableString *gLog = nil;
static NSMutableString *gNet = nil;
static NSUInteger gNetBytes = 0;
static NSString *gDocDir = nil;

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

static void QZLog(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *line = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    if (!gLog) gLog = [NSMutableString new];
    [gLog appendString:line];
    [gLog appendString:@"\n"];
}

static NSString *QZDocPath(NSString *name) {
    if (!gDocDir) gDocDir = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    return [gDocDir stringByAppendingPathComponent:name];
}

#pragma mark - 抓包

static BOOL QZLooksInteresting(const char *b, size_t n) {
    for (size_t i = 0; i + 4 < n; i++) {
        if (memcmp(b + i, "HTTP", 4) == 0) return YES;
        if (memcmp(b + i, "POST", 4) == 0) return YES;
        if (memcmp(b + i, "GET ", 4) == 0) return YES;
    }
    for (size_t i = 0; i < n; i++) {
        if (b[i] == '{' || b[i] == '[') return YES;
    }
    return NO;
}

static void QZNetLog(const char *dir, int fd, const void *buf, size_t n) {
    if (n == 0 || gNetBytes > (256 * 1024)) return;
    if (!QZLooksInteresting((const char *)buf, n)) return;

    size_t len = n > 4096 ? 4096 : n;
    NSMutableString *s = [NSMutableString stringWithFormat:@"\n[%@ fd=%d len=%zu]\n", dir, fd, n];
    NSData *d = [NSData dataWithBytes:buf length:len];
    NSString *txt = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
    if (txt) {
        [s appendString:txt];
    } else {
        const unsigned char *p = (const unsigned char *)buf;
        for (size_t i = 0; i < len && i < 1024; i++) {
            char c = (p[i] >= 0x20 && p[i] < 0x7f) ? (char)p[i] : '.';
            [s appendFormat:@"%c", c];
        }
    }
    if (!gNet) gNet = [NSMutableString new];
    [gNet appendString:s];
    gNetBytes += s.length;
}

static ssize_t (*r_recv)(int, void *, size_t, int);
static ssize_t (*r_send)(int, const void *, size_t, int);
static ssize_t (*r_recvfrom)(int, void *, size_t, int, struct sockaddr *, socklen_t *);
static ssize_t (*r_sendto)(int, const void *, size_t, int, const struct sockaddr *, socklen_t);

static void QZResolve(void) {
    if (!r_recv)  r_recv  = dlsym(RTLD_NEXT, "recv");
    if (!r_send)  r_send  = dlsym(RTLD_NEXT, "send");
    if (!r_recvfrom) r_recvfrom = dlsym(RTLD_NEXT, "recvfrom");
    if (!r_sendto)   r_sendto   = dlsym(RTLD_NEXT, "sendto");
}

static ssize_t z_recv(int fd, void *buf, size_t len, int flags) {
    QZResolve();
    ssize_t n = r_recv(fd, buf, len, flags);
    if (n > 0) QZNetLog(@"RESP", fd, buf, (size_t)n);
    return n;
}
static ssize_t z_send(int fd, const void *buf, size_t len, int flags) {
    QZResolve();
    if (len > 0) QZNetLog(@"REQ", fd, buf, len);
    return r_send(fd, buf, len, flags);
}
static ssize_t z_recvfrom(int fd, void *buf, size_t len, int flags, struct sockaddr *a, socklen_t *alen) {
    QZResolve();
    ssize_t n = r_recvfrom(fd, buf, len, flags, a, alen);
    if (n > 0) QZNetLog(@"RESP4", fd, buf, (size_t)n);
    return n;
}
static ssize_t z_sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *a, socklen_t alen) {
    QZResolve();
    if (len > 0) QZNetLog(@"REQ4", fd, buf, len);
    return r_sendto(fd, buf, len, flags, a, alen);
}

#pragma mark - 其它终止路径

static int z_abort_payload(void *p1, void *p2, void *p3, void *p4) {
    QZLog(@"abort_with_payload swallowed");
    return 0;
}
static void z_os_crash(const char *msg) {
    QZLog(@"os_crash swallowed: %s", msg ?: "");
}

#define QZ_INTERPOSE(repl, orig) \
    __attribute__((used)) static struct { const void *r; const void *o; } \
    _qz_ip_##orig __attribute__((section("__DATA,__interpose"))) = \
        { (const void *)(unsigned long)&repl, (const void *)(unsigned long)&orig };

QZ_INTERPOSE(z_recv, recv)
QZ_INTERPOSE(z_send, send)
QZ_INTERPOSE(z_recvfrom, recvfrom)
QZ_INTERPOSE(z_sendto, sendto)
QZ_INTERPOSE(z_abort_payload, abort_with_payload)
QZ_INTERPOSE(z_os_crash, os_crash)

#pragma mark - 输出

static void QZDump(NSString *tag) {
    NSMutableString *all = [NSMutableString string];
    [all appendString:gLog ?: @""];
    [all appendFormat:@"%@ net=%lu bytes\n===== TRAFFIC =====\n", tag, (unsigned long)gNetBytes];
    [all appendString:gNet ?: @"(none)\n"];
    QZSetClip(all);
    @try { [all writeToFile:QZDocPath(@"qz_net.txt") atomically:YES encoding:NSUTF8StringEncoding error:nil]; }
    @catch (NSException *e) { }
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZLog(@"QZ1 v11 ctor %s", __DATE__);
        QZResolve();
        QZLog(@"net hooks: recv=%d send=%d recvfrom=%d sendto=%d",
              r_recv != NULL, r_send != NULL, r_recvfrom != NULL, r_sendto != NULL);

        double marks[] = {3.0, 6.0, 10.0, 20.0, 40.0, 70.0};
        for (int i = 0; i < 6; i++) {
            double t = marks[i];
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(t * NSEC_PER_SEC)),
                           dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
                @autoreleasepool { QZDump([NSString stringWithFormat:@"QZ t=%.0fs", t]); }
            });
        }
    }
}
