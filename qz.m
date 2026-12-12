// qz_net.m v12 —— 抓包版（重写，去掉一切递归风险）
//
// v11 崩在 SIGSEGV / KERN_PROTECTION_FAILURE @ 0x16fa3bfd0（栈地址）= 栈溢出，
// 原因是 recv/send 的重定向函数里又调了 Foundation（NSString/NSData），
// 而 dlsym(RTLD_NEXT,...) 有可能把"真实函数"解析回自己的桩 → 无限递归。
//
// v12 的做法：
//   1) 真实函数用 dlopen("/usr/lib/libsystem_c.dylib") + dlsym 拿，并检测
//      "解析回来是不是我自己"，是就放弃挂钩（宁可没数据，也不能崩）
//   2) 热路径【完全不碰 Foundation】：只用 pthread_mutex + memcpy 写进静态缓冲区
//   3) 只挂 recv / send 两个，去掉 recvfrom/sendto（减少面）
//   4) 加 __thread 重入保护
//
// 编译：
//   xcrun --sdk iphoneos clang -arch arm64 -dynamiclib -O0 -g0 -mios-version-min=13.0 \
//     -framework Foundation -framework UIKit -fobjc-arc -o qz.dylib qz_net.m

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <dlfcn.h>
#import <pthread.h>
#import <unistd.h>
#import <sys/socket.h>
#import <dispatch/dispatch.h>
#import <string.h>
#import <stdio.h>

static char gBuf[256 * 1024];
static size_t gLen = 0;
static pthread_mutex_t gLock = PTHREAD_MUTEX_INITIALIZER;
static __thread int gIn = 0;
static NSString *gDocDir = nil;

static ssize_t (*r_recv)(int, void *, size_t, int) = NULL;
static ssize_t (*r_send)(int, const void *, size_t, int) = NULL;
static int gHookOK = 0;

static ssize_t z_recv(int, void *, size_t, int);
static ssize_t z_send(int, const void *, size_t, int);

static void *QZLib(const char *path) {
    void *h = dlopen(path, RTLD_LAZY);
    return h;
}

static void QZResolve(void) {
    if (gHookOK) return;
    void *h1 = QZLib("/usr/lib/libsystem_c.dylib");
    void *h2 = QZLib("/usr/lib/system/libsystem_kernel.dylib");
    void *p;

    p = h1 ? dlsym(h1, "recv") : NULL;
    if (!p && h2) p = dlsym(h2, "recv");
    if (p && p != (void *)z_recv) r_recv = (ssize_t (*)(int, void *, size_t, int))p;

    p = h1 ? dlsym(h1, "send") : NULL;
    if (!p && h2) p = dlsym(h2, "send");
    if (p && p != (void *)z_send) r_send = (ssize_t (*)(int, const void *, size_t, int))p;

    gHookOK = (r_recv && r_send) ? 1 : 0;
}

static BOOL QZInteresting(const unsigned char *p, size_t n) {
    size_t lim = n < 4096 ? n : 4096;
    for (size_t i = 0; i + 4 < lim; i++) {
        if (!memcmp(p + i, "HTTP", 4)) return YES;
        if (!memcmp(p + i, "POST", 4)) return YES;
        if (!memcmp(p + i, "GET ", 4)) return YES;
    }
    for (size_t i = 0; i < lim; i++) {
        if (p[i] == '{' || p[i] == '[') return YES;
    }
    return NO;
}

static void QZAppend(const char *tag, int fd, const void *data, size_t n) {
    if (n == 0) return;
    const unsigned char *p = (const unsigned char *)data;
    if (!QZInteresting(p, n)) return;

    size_t keep = n < 3072 ? n : 3072;
    pthread_mutex_lock(&gLock);
    if (gLen + keep + 128 < sizeof(gBuf)) {
        int k = snprintf(gBuf + gLen, 96, "\n[%s fd=%d len=%zu]\n", tag, fd, n);
        if (k > 0) gLen += (size_t)k;
        memcpy(gBuf + gLen, p, keep);
        gLen += keep;
        for (size_t i = 0; i < keep; i++) {
            unsigned char c = (unsigned char)gBuf[gLen - keep + i];
            if (c < 0x09 || (c > 0x0d && c < 0x20) || c == 0x7f) gBuf[gLen - keep + i] = '.';
        }
    }
    pthread_mutex_unlock(&gLock);
}

static ssize_t z_recv(int fd, void *buf, size_t len, int flags) {
    QZResolve();
    if (!r_recv) return -1;
    if (gIn) return r_recv(fd, buf, len, flags);
    gIn = 1;
    ssize_t n = r_recv(fd, buf, len, flags);
    gIn = 0;
    if (n > 0) QZAppend("RESP", fd, buf, (size_t)n);
    return n;
}

static ssize_t z_send(int fd, const void *buf, size_t len, int flags) {
    QZResolve();
    if (!r_send) return -1;
    if (gIn) return r_send(fd, buf, len, flags);
    gIn = 1;
    if (len > 0) QZAppend("REQ", fd, buf, len);
    ssize_t n = r_send(fd, buf, len, flags);
    gIn = 0;
    return n;
}

#define QZ_INTERPOSE(repl, orig) \
    __attribute__((used)) static struct { const void *r; const void *o; } \
    _qz_ip_##orig __attribute__((section("__DATA,__interpose"))) = \
        { (const void *)(unsigned long)&repl, (const void *)(unsigned long)&orig };

QZ_INTERPOSE(z_recv, recv)
QZ_INTERPOSE(z_send, send)

#pragma mark - 输出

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
    pthread_mutex_lock(&gLock);
    size_t n = gLen;
    char *copy = malloc(n + 1);
    if (copy) { memcpy(copy, gBuf, n); copy[n] = 0; }
    pthread_mutex_unlock(&gLock);

    NSMutableString *all = [NSMutableString string];
    [all appendFormat:@"QZ12 %@ hooks=%d captured=%zu\n===== TRAFFIC =====\n", tag, gHookOK, n];
    if (copy) {
        NSString *s = [[NSString alloc] initWithBytes:copy length:n encoding:NSUTF8StringEncoding];
        if (!s) s = [[NSString alloc] initWithBytes:copy length:n encoding:NSISOLatin1StringEncoding];
        [all appendString:s ?: @"(decode fail)"];
        free(copy);
    }
    [all appendString:@"\n===== END =====\n"];
    QZSetClip(all);
    if (!gDocDir) gDocDir = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    @try { [all writeToFile:[gDocDir stringByAppendingPathComponent:@"qz_net.txt"]
                 atomically:YES encoding:NSUTF8StringEncoding error:nil]; } @catch (NSException *e) { }
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZResolve();
        double marks[] = {2.0, 5.0, 10.0, 20.0, 40.0, 70.0};
        for (int i = 0; i < 6; i++) {
            double t = marks[i];
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(t * NSEC_PER_SEC)),
                           dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
                @autoreleasepool { QZDump([NSString stringWithFormat:@"t=%.0fs", t]); }
            });
        }
    }
}
