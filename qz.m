// qz.m v35 —— 全量抓包（为"重放成功响应"做准备）
//
// 前一轮的结论：qxt+0x9c92a4 不是一个能随便调用的函数——它和调用方共用同一个
// 控制流平坦化状态机（函数体直接跳转到 0x9c7b0c 那个派发器），
// 手里没带 x19~x26 那套寄存器状态，进去就是个空转。
// 所以"直接调 UI 创建函数"这条路封死。
//
// 剩下唯一能走通的：让 App 自己的验证流程成功 —— 也就是把服务器的"成功响应"重放给它。
// v35 只做一件事：把一次成功验证的完整报文抓下来（请求 + 响应，全 fd 无过滤）。
//
// 编译：
//   xcrun --sdk iphoneos clang -arch arm64 -dynamiclib -O0 -g0 -mios-version-min=13.0 \
//     -framework Foundation -framework UIKit -fobjc-arc -o qz.dylib qz.m

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <sys/socket.h>
#import <sys/syscall.h>
#import <unistd.h>
#import <dispatch/dispatch.h>
#import <string.h>
#import <stdio.h>

static NSMutableString *gLog = nil;
static BOOL gBusy = NO;
static int gCount = 0;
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
        if (gLog.length < 250000) { [gLog appendString:s]; [gLog appendString:@"\n"]; }
    } @catch (NSException *e) { }
    gBusy = NO;
}

#ifdef SYS_recvfrom
#define QZ_SOCK 1
#endif

#ifdef QZ_SOCK
// 只看"像加密数据"的包：可打印字符占比低的，才算
static BOOL QZEncrypted(const unsigned char *p, size_t n) {
    if (n == 0) return NO;
    size_t printable = 0, lim = n < 512 ? n : 512;
    for (size_t i = 0; i < lim; i++)
        if ((p[i] >= 0x20 && p[i] < 0x7f) || p[i] == 0x0a || p[i] == 0x0d || p[i] == 0x09) printable++;
    return (printable * 100 / lim) < 40;      // 可打印 < 40% → 视为加密/二进制
}

static void QZLog2(const char *dir, int fd, const void *buf, size_t n) {
    if (n == 0 || n > 65536 || gCount > 100) return;
    if (n < 8 || n > 600) return;                       // 只留可疑尺寸
    const unsigned char *p = (const unsigned char *)buf;
    if (!QZEncrypted(p, n)) return;                     // 游戏那堆明文 HTTP 全部丢掉
    gCount++;
    size_t keep = n < 128 ? n : 128;
    NSMutableString *h = [NSMutableString string];
    for (size_t i = 0; i < keep; i++) [h appendFormat:@"%02x", p[i]];
    QZAdd(@"%s fd=%d len=%zu  %@", dir, fd, n, h);
}

static ssize_t z_recv(int fd, void *buf, size_t len, int flags) {
    ssize_t n = (ssize_t)syscall(SYS_recvfrom, fd, buf, len, flags, 0, 0);
    if (n > 0) @autoreleasepool { QZLog2("RESP", fd, buf, (size_t)n); }
    return n;
}
static ssize_t z_send(int fd, const void *buf, size_t len, int flags) {
    if (len > 0) @autoreleasepool { QZLog2("REQ", fd, buf, len); }
    return (ssize_t)syscall(SYS_sendto, fd, buf, len, flags, 0, 0);
}
static ssize_t z_recvfrom(int fd, void *buf, size_t len, int flags, struct sockaddr *a, socklen_t *al) {
    ssize_t n = (ssize_t)syscall(SYS_recvfrom, fd, buf, len, flags, a, al);
    if (n > 0) @autoreleasepool { QZLog2("RESP4", fd, buf, (size_t)n); }
    return n;
}
static ssize_t z_sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *a, socklen_t al) {
    if (len > 0) @autoreleasepool { QZLog2("REQ4", fd, buf, len); }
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

static void QZDump(NSString *tag) {
    gBusy = YES;
    NSMutableString *all = [NSMutableString stringWithFormat:@"QZ36 %@ packets=%d\n", tag, gCount];
    [all appendString:gLog ?: @"(empty)"];
    gBusy = NO;
    QZClip(all);
    if (!gDocDir) gDocDir = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    @try { [all writeToFile:[gDocDir stringByAppendingPathComponent:@"qz_v35.txt"]
                 atomically:YES encoding:NSUTF8StringEncoding error:nil]; } @catch (NSException *e) { }
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZAdd(@"QZ36 ctor %s", __DATE__);
        double marks[] = {40.0, 70.0, 100.0};
        for (int i = 0; i < 3; i++) {
            double t = marks[i];
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(t * NSEC_PER_SEC)),
                           dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
                @autoreleasepool { QZDump([NSString stringWithFormat:@"t=%.0fs", t]); }
            });
        }
    }
}
