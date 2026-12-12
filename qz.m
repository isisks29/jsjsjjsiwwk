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
#import <sys/uio.h>
#import <netinet/in.h>
#import <arpa/inet.h>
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

// 有些客户端收数据用的是 read() 而不是 recv()
static ssize_t z_read(int fd, void *buf, size_t len) {
    ssize_t n = (ssize_t)syscall(SYS_read, fd, buf, len);
    if (n > 0) @autoreleasepool { QZLog2("READ", fd, buf, (size_t)n); }
    return n;
}

// 再补三条可能路径：recvmsg / sendmsg / readv，外加 connect 记录（用来认出哪个 fd 是验证用的）
static void QZLogIov(const char *dir, int fd, const struct iovec *iov, int cnt) {
    for (int i = 0; i < cnt && i < 3; i++)
        if (iov[i].iov_base && iov[i].iov_len)
            @autoreleasepool { QZLog2(dir, fd, iov[i].iov_base, iov[i].iov_len); }
}

#ifdef SYS_recvmsg
static ssize_t z_recvmsg(int fd, struct msghdr *msg, int flags) {
    ssize_t n = (ssize_t)syscall(SYS_recvmsg, fd, msg, flags);
    if (n > 0 && msg) @autoreleasepool { QZLogIov("RMSG", fd, msg->msg_iov, (int)msg->msg_iovlen); }
    return n;
}
#else
#define z_recvmsg NULL
#endif

#ifdef SYS_sendmsg
static ssize_t z_sendmsg(int fd, const struct msghdr *msg, int flags) {
    if (msg) @autoreleasepool { QZLogIov("SMSG", fd, msg->msg_iov, (int)msg->msg_iovlen); }
    return (ssize_t)syscall(SYS_sendmsg, fd, msg, flags);
}
#else
#define z_sendmsg NULL
#endif

#ifdef SYS_readv
static ssize_t z_readv(int fd, const struct iovec *iov, int cnt) {
    ssize_t n = (ssize_t)syscall(SYS_readv, fd, iov, cnt);
    if (n > 0) @autoreleasepool { QZLogIov("RDV", fd, iov, cnt); }
    return n;
}
#else
#define z_readv NULL
#endif

// connect 记录：哪个 fd 连到了哪个地址端口
static int z_connect(int fd, const struct sockaddr *addr, socklen_t len) {
    if (addr) {
        char host[64] = {0};
        if (addr->sa_family == AF_INET) {
            const struct sockaddr_in *a4 = (const struct sockaddr_in *)addr;
            const unsigned char *b = (const unsigned char *)&a4->sin_addr;
            snprintf(host, sizeof(host), "%u.%u.%u.%u:%u",
                     b[0], b[1], b[2], b[3], ntohs(a4->sin_port));
        } else if (addr->sa_family == AF_INET6) {
            snprintf(host, sizeof(host), "[ipv6]:%u",
                     ntohs(((const struct sockaddr_in6 *)addr)->sin6_port));
        }
        QZAdd(@"[CONNECT] fd=%d -> %s", fd, host);
    }
    return (int)syscall(SYS_connect, fd, addr, len);
}

#define QZ_INTERPOSE(repl, orig) \
    __attribute__((used)) static struct { const void *r; const void *o; } \
    _qz_ip_##orig __attribute__((section("__DATA,__interpose"))) = \
        { (const void *)(unsigned long)&repl, (const void *)(unsigned long)&orig };

QZ_INTERPOSE(z_recv, recv)
QZ_INTERPOSE(z_send, send)
QZ_INTERPOSE(z_recvfrom, recvfrom)
QZ_INTERPOSE(z_sendto, sendto)
QZ_INTERPOSE(z_read, read)
QZ_INTERPOSE(z_connect, connect)
#ifdef SYS_recvmsg
QZ_INTERPOSE(z_recvmsg, recvmsg)
#endif
#ifdef SYS_sendmsg
QZ_INTERPOSE(z_sendmsg, sendmsg)
#endif
#ifdef SYS_readv
QZ_INTERPOSE(z_readv, readv)
#endif
#endif

static void QZDump(NSString *tag) {
    gBusy = YES;
    NSMutableString *all = [NSMutableString stringWithFormat:@"QZ38 %@ packets=%d\n", tag, gCount];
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
        QZAdd(@"QZ38 ctor %s", __DATE__);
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
