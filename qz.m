// qz.m v7 —— 运行时打补丁（磁盘文件不动，绕开加固的完整性自检）
//
// 原版 qxt.dylib 一个字节不改；本 dylib 在「授权验证」弹窗出现的那一刻，
// 把 qxt 基址+0x7E9AF4 处的
//     csel w26, w10, w9, eq      (1A89015A)
// 改成
//     mov  w26, w10              (2A0A03FA)
// 也就是让"校验失败"分支永远走不到，直接进"通过"路径。
//
// 时机选在弹窗出现时，是因为那时启动阶段的完整性自检已经跑完了。
//
// 编译：
//   xcrun --sdk iphoneos clang -arch arm64 -dynamiclib -O0 -g0 -mios-version-min=13.0 \
//     -framework Foundation -framework UIKit -framework Security -fobjc-arc -o qz.dylib qz.m

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>
#import <mach/vm_map.h>
#import <libkern/OSCacheControl.h>
#import <sys/mman.h>
#import <dispatch/dispatch.h>
#import <string.h>
#import <errno.h>
#import <unistd.h>

static NSMutableString *gLog = nil;
static NSMutableString *gUI = nil;
static BOOL gPatched = NO;
static BOOL gBusy = NO;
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

#pragma mark - 打补丁

#define QXT_SITE   0x7e9af4u
#define QXT_ORIG   0x1A89015Au
#define QXT_NEW    0x2A0A03FAu

static void QZApplyPatch(NSString *why) {
    if (gPatched) return;
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name || !strstr(name, "qxt")) continue;

        uintptr_t base = (uintptr_t)_dyld_get_image_header(i);
        uint32_t *site = (uint32_t *)(base + QXT_SITE);
        uint32_t cur = *site;
        QZLog(@"PATCH try why=%@ img=%u base=%p site=%p cur=%08X", why, i, (void *)base, site, cur);
        if (cur == QXT_NEW) { gPatched = YES; QZLog(@"PATCH already"); return; }
        if (cur != QXT_ORIG) { QZLog(@"PATCH abort: unexpected bytes"); return; }

        vm_address_t page = (vm_address_t)site & ~(vm_page_size - 1);
        kern_return_t kr = vm_protect(mach_task_self(), page, vm_page_size, false,
                                      VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
        QZLog(@"PATCH vm_protect(RW|COPY) kr=%d", (int)kr);
        if (kr != KERN_SUCCESS) {
            int r = mprotect((void *)page, vm_page_size, PROT_READ | PROT_WRITE | PROT_EXEC);
            QZLog(@"PATCH mprotect(RWX) ret=%d errno=%d", r, errno);
        }

        *site = QXT_NEW;
        sys_icache_invalidate(site, sizeof(uint32_t));

        vm_protect(mach_task_self(), page, vm_page_size, false,
                   VM_PROT_READ | VM_PROT_EXECUTE);
        mprotect((void *)page, vm_page_size, PROT_READ | PROT_EXEC);

        uint32_t after = *site;
        gPatched = (after == QXT_NEW);
        QZLog(@"PATCH result after=%08X ok=%d", after, gPatched);
        return;
    }
    QZLog(@"PATCH qxt not found");
}

#pragma mark - UI hook（只用来当触发器 + 记录文案）

static IMP o_alertCreate;

static id z_alertCreate(id self, SEL _cmd, NSString *title, NSString *msg, NSInteger style) {
    if (!gBusy) {
        gBusy = YES;
        @try {
            if (!gUI) gUI = [NSMutableString new];
            [gUI appendFormat:@"[ALERT] %@ | %@\n", title, msg];
        } @catch (NSException *e) { }
        gBusy = NO;
        // 弹窗出现 = 启动自检已完成，这里打补丁最安全
        QZApplyPatch(@"alert");
    }
    return ((id (*)(id, SEL, NSString *, NSString *, NSInteger))o_alertCreate)(self, _cmd, title, msg, style);
}

static void QZInstall(void) {
    Class AC = NSClassFromString(@"UIAlertController");
    if (!AC) { QZLog(@"UIAlertController nil"); return; }
    Method m = class_getClassMethod(AC, @selector(alertControllerWithTitle:message:preferredStyle:));
    if (!m) { QZLog(@"alert selector not found"); return; }
    o_alertCreate = method_getImplementation(m);
    method_setImplementation(m, (IMP)z_alertCreate);
    QZLog(@"hook installed");
}

#pragma mark - 汇总

static void QZDump(NSString *tag) {
    NSMutableString *all = [NSMutableString string];
    [all appendString:gLog ?: @""];
    [all appendFormat:@"%@ patched=%d\n---- UI ----\n", tag, gPatched];
    [all appendString:gUI ?: @"(no alert)\n"];
    QZSetClip(all);
    @try { [all writeToFile:QZDocPath(@"qz_v7.txt") atomically:YES encoding:NSUTF8StringEncoding error:nil]; }
    @catch (NSException *e) { }
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZLog(@"QZ1 v7 ctor %s", __DATE__);
        QZInstall();

        // 兜底：万一 hook 没触发，到点也打一次（幂等）
        for (int i = 0; i < 4; i++) {
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)((8 + i * 6) * NSEC_PER_SEC)),
                           dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
                @autoreleasepool {
                    if (!gPatched) QZApplyPatch([NSString stringWithFormat:@"timer"]);
                }
            });
        }
        // 10 秒、30 秒各给一版剪贴板
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC)),
                       dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            @autoreleasepool { QZDump(@"QZ2 t=10s"); }
        });
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(30 * NSEC_PER_SEC)),
                       dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            @autoreleasepool { QZDump(@"QZ3 t=30s"); }
        });
    }
}
