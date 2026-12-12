// qz.m v17 —— 只做死亡取证，不抓包、不拦截
//
// 已知：cracked2（打了 4 字节补丁的 qxt）无论是否注入 dylib，都会在"授权验证"
// 弹窗前静默消失，且【不生成 ips】。静默 + 无 ips 只有两种可能：
//   A. 进程自己调 exit()/_exit()  —— atexit 会执行
//   B. 被 SIGKILL 干掉（内核/AMFI/看门狗）—— atexit 不会执行
// v17 就干一件事：把 A 和 B 分开。
//
//  · 注册 atexit：它跑到了就说明是 exit() 路径
//  · 装 SIGSEGV/SIGABRT/SIGILL/SIGTRAP/SIGBUS/SIGTERM 处理器：走信号的就记信号号
//  · 每 1 秒把心跳写进剪贴板：无论怎么死，都能看到死在第几秒
//
// 编译：
//   xcrun --sdk iphoneos clang -arch arm64 -dynamiclib -O0 -g0 -mios-version-min=13.0 \
//     -framework Foundation -framework UIKit -fobjc-arc -o qz.dylib qz.m

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <signal.h>
#import <unistd.h>
#import <stdlib.h>
#import <dispatch/dispatch.h>

static volatile int gSig = 0;
static volatile int gBeat = 0;
static char gNote[256];

static void QZSetClip(NSString *s) {
    if (!s) return;
    @try { [UIPasteboard generalPasteboard].string = s; } @catch (NSException *e) { }
}

static void QZBeat(void) {
    NSMutableString *s = [NSMutableString string];
    [s appendFormat:@"QZ17 heartbeat=%d\n", gBeat];
    if (gSig) [s appendFormat:@"SIGNAL=%d\n", gSig];
    if (gNote[0]) [s appendFormat:@"NOTE=%s\n", gNote];
    [s appendString:@"(如果这行之后没有 ATEXIT，说明是被 SIGKILL 杀的)\n"];
    QZSetClip(s);
}

// atexit：只有走 exit()/_exit() 的正常退出才会执行
static void QZAtExit(void) {
    strncpy(gNote, "ATEXIT_RAN", sizeof(gNote) - 1);
    QZBeat();
}

static void QZSigHandler(int sig, siginfo_t *si, void *ctx) {
    gSig = sig;
    // 信号处理器里不碰 ObjC，只记录，然后走 exit() 让 atexit 去写剪贴板
    exit(0);
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        atexit(QZAtExit);

        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_sigaction = QZSigHandler;
        sa.sa_flags = SA_SIGINFO;
        int sigs[] = {SIGSEGV, SIGABRT, SIGILL, SIGTRAP, SIGBUS, SIGTERM, SIGFPE};
        for (int i = 0; i < 7; i++) sigaction(sigs[i], &sa, NULL);

        strncpy(gNote, "ctor_ok", sizeof(gNote) - 1);
        QZBeat();

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                       dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            for (int i = 0; i < 120; i++) {
                gBeat = i;
                @autoreleasepool { QZBeat(); }
                usleep(1000000);
            }
        });
    }
}
