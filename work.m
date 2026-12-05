// work.m
// 课程作业附加题：注入目标后削弱卡密校验，使面板进入“已授权”路径。
// 仅静态分析推导；未在真机运行验证。
//
// 关键证据（文件偏移 = 运行地址 - 映像基址）：
//   0x730338 : bl key_compare；0x73033C cmp w0,#0；0 = 匹配
//   0x73821C : 时间窗判定，返回 w0（0/1）
//
// 编译：课程给定的 iphoneos clang 命令；产物 ad-hoc 签名后注入。

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <libkern/OSCacheControl.h>
#import <sys/mman.h>
#import <dispatch/dispatch.h>
#import <stdint.h>
#import <string.h>
#import <unistd.h>

static BOOL g_done = NO;

static BOOL vx_write(uintptr_t addr, const uint32_t *words, size_t count) {
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0) return NO;

    uintptr_t start = addr & ~((uintptr_t)page - 1u);
    uintptr_t end = (addr + count * 4u + (uintptr_t)page - 1u) & ~((uintptr_t)page - 1u);
    size_t len = (size_t)(end - start);

    if (mprotect((void *)start, len, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        NSLog(@"[work] mprotect(rwx) failed at 0x%lx", (unsigned long)addr);
        return NO;
    }

    memcpy((void *)addr, words, count * 4u);
    sys_icache_invalidate((void *)addr, count * 4u);

    if (mprotect((void *)start, len, PROT_READ | PROT_EXEC) != 0) {
        NSLog(@"[work] mprotect(rx) restore failed at 0x%lx", (unsigned long)addr);
    }
    return YES;
}

static BOOL vx_yes(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return YES;
}

static double vx_far(id self, SEL _cmd) {
    (void)self;
    (void)_cmd;
    return 1.0e12;
}

static void vx_retry(void) {
    static int tries = 0;
    if (g_done) return;
    if (++tries > 40) {
        NSLog(@"[work] target class not found");
        return;
    }

    Class cls = NSClassFromString(@"_0xA7F3B2E9");
    if (!cls) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.25 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            vx_retry();
        });
        return;
    }

    Dl_info info;
    if (dladdr((__bridge void *)cls, &info) == 0 || info.dli_fbase == NULL) {
        NSLog(@"[work] dladdr failed for target class");
        return;
    }

    uintptr_t base = (uintptr_t)info.dli_fbase;
    NSLog(@"[work] target base = 0x%lx", (unsigned long)base);

    // 1) 卡密比较：把 bl key_compare 替换为 mov w0,#0。
    //    0x73033C 紧接 cmp w0,#0；结果为 0 时走“匹配”分支。
    const uint32_t key_patch = 0x52800000u; // mov w0, #0
    BOOL key_ok = vx_write(base + 0x730338u, &key_patch, 1);

    // 2) 时间窗判定：0x73821C 返回 0/1，替换为 mov w0,#1; ret。
    //    该补丁假设返回 1 表示“时间有效”；如目标语义相反，删除此段。
    const uint32_t time_patch[2] = { 0x52800020u, 0xD65F03C0u }; // mov w0,#1 ; ret
    BOOL time_ok = vx_write(base + 0x73821Cu, time_patch, 2);

    // 3) 兜底：把授权相关 getter 固定为“已授权 / 未过期”。
    Method m;
    m = class_getInstanceMethod(cls, NSSelectorFromString(@"vdf90d62172d013"));
    if (m) method_setImplementation(m, (IMP)vx_yes);

    m = class_getInstanceMethod(cls, NSSelectorFromString(@"ve812ee3e3eb4d9"));
    if (m) method_setImplementation(m, (IMP)vx_yes);

    m = class_getInstanceMethod(cls, NSSelectorFromString(@"v142c34ab2e49b1"));
    if (m) method_setImplementation(m, (IMP)vx_far);

    NSLog(@"[work] key_patch=%d time_patch=%d", key_ok, time_ok);
    g_done = YES;
}

__attribute__((constructor))
static void work_init(void) {
    @autoreleasepool {
        vx_retry();
    }
}
