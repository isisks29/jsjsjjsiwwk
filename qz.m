// qz.m v18 —— 只拦 exit / _exit，验证"静默退出"到底走不走 libc
//
// v17 结果：heartbeat=3 就没了，ATEXIT 没跑、信号处理器也没触发。
// 这有两种解释：
//   1) 被 SIGKILL 干掉（atexit 自然不跑）
//   2) 调的是 _exit()  —— 注意：_exit 本身就不执行 atexit 处理器！
// 所以 v18 直接拦 _exit / exit：拦到就说明是 2，并且把调用栈打出来。
//
// 拦到之后【不真的退出】，直接返回调用者——如果自毁逻辑就这么被跳过，
// 打过的 4 字节补丁就能生效了。
//
// 编译：
//   xcrun --sdk iphoneos clang -arch arm64 -dynamiclib -O0 -g0 -mios-version-min=13.0 \
//     -framework Foundation -framework UIKit -fobjc-arc -o qz.dylib qz.m

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <unistd.h>
#import <stdlib.h>
#import <dispatch/dispatch.h>
#import <string.h>

static NSMutableString *gLog = nil;
static volatile int gBeat = 0;

static void QZSetClip(NSString *s) {
    if (!s) return;
    @try { [UIPasteboard generalPasteboard].string = s; } @catch (NSException *e) { }
}

static NSString *QZBT(void) {
    NSArray *a = [NSThread callStackReturnAddresses];
    NSMutableString *s = [NSMutableString string];
    NSUInteger n = a.count < 18 ? a.count : 18;
    for (NSUInteger i = 0; i < n; i++) {
        unsigned long long v = [a[i] unsignedLongLongValue] & 0xFFFFFFFFFFULL;
        [s appendFormat:@"%llx ", v];
    }
    return s;
}

static void QZAppend(NSString *line) {
    if (!gLog) gLog = [NSMutableString new];
    if (gLog.length < 100000) { [gLog appendString:line]; [gLog appendString:@"\n"]; }
    NSMutableString *s = [NSMutableString stringWithFormat:@"QZ18 beat=%d\n", gBeat];
    [s appendString:gLog];
    QZSetClip(s);
}

#pragma mark - 被拦截的退出

static void z_exit(int code) {
    QZAppend([NSString stringWithFormat:@"[EXIT caught] code=%d\n  BT: %@", code, QZBT()]);
    // 不退出，返回调用者
}

#define QZ_INTERPOSE(repl, orig) \
    __attribute__((used)) static struct { const void *r; const void *o; } \
    _qz_ip_##orig __attribute__((section("__DATA,__interpose"))) = \
        { (const void *)(unsigned long)&repl, (const void *)(unsigned long)&orig };

QZ_INTERPOSE(z_exit, _exit)
QZ_INTERPOSE(z_exit, exit)

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZAppend(@"ctor ok");
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                       dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            for (int i = 0; i < 120; i++) {
                gBeat = i;
                @autoreleasepool {
                    NSMutableString *s = [NSMutableString stringWithFormat:@"QZ18 beat=%d\n", gBeat];
                    [s appendString:gLog ?: @""];
                    QZSetClip(s);
                }
                usleep(1000000);
            }
        });
    }
}
