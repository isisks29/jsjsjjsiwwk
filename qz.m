// qz.m v21 —— 最后一张牌：骗过"读自己内存"的自校验
//
// 已知：改了 qxt 的 __TEXT 之后，进程在 3 秒被杀，用户态一切都拦不到。
// 但 qxt 导入了这几个符号，很说明问题：
//     _vm_read_overwrite   _vm_write   _mach_msg   _thread_get_state
// 一个正常外挂不会去读自己的内存。**自校验大概率是通过 vm_read_overwrite
// 把代码段读出来算哈希的** —— 而不是直接读指针（那样我们拦不到才奇怪）。
//
// 那就有解了：在 vm_read_overwrite 返回给它的缓冲区里，把那 4 个字节
// **改回原值**。壳算出来的哈希就等于"未修改的代码"，检查自然通过；
// 而我们真正的补丁仍然留在内存里继续生效。
//
// 这是纯数据操作：不碰代码页、不触发签名校验。
//
// 编译：
//   xcrun --sdk iphoneos clang -arch arm64 -dynamiclib -O0 -g0 -mios-version-min=13.0 \
//     -framework Foundation -framework UIKit -framework Security -fobjc-arc -o qz.dylib qz.m

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>

#import <dispatch/dispatch.h>
#import <string.h>
#import <stdlib.h>

// iOS SDK 的 mach/mach_vm.h 是 macOS 专用（直接 #error unsupported），
// 所以这里手写声明，类型用定宽整数，符号本身在 libsystem_kernel 里。
extern kern_return_t mach_vm_read_overwrite(vm_map_t target_task,
                                            uint64_t address,
                                            uint64_t size,
                                            uint64_t data,
                                            uint64_t *outsize);

#define QZ_SITE_OFF  0x7e9af4UL
#define QZ_ORIG_WORD 0x1A89015Au   /* csel w26, w10, w9, eq —— 原始指令 */
#define QZ_NEW_WORD  0x2A0A03FAu   /* mov  w26, w10       —— 我们的补丁 */

static NSMutableString *gLog = nil;
static int gHits = 0;
static volatile int gBeat = 0;
static BOOL gFound = NO;

static void QZClip(NSString *s) {
    if (!s) return;
    @try { [UIPasteboard generalPasteboard].string = s; } @catch (NSException *e) { }
}

static void QZAdd(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    if (!gLog) gLog = [NSMutableString new];
    if (gLog.length < 40000) { [gLog appendString:s]; [gLog appendString:@"\n"]; }
    QZClip(gLog);
}

static uintptr_t QZQXTBase(void) {
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *nm = _dyld_get_image_name(i);
        if (nm && strstr(nm, "qxt")) return (uintptr_t)_dyld_get_image_header(i);
    }
    return 0;
}

#pragma mark - 拦截 vm_read_overwrite

static kern_return_t z_vm_read(vm_map_t task, vm_address_t addr, vm_size_t size,
                               vm_address_t data, vm_size_t *outsize) {
    uint64_t out64 = 0;
    kern_return_t kr = mach_vm_read_overwrite((vm_map_t)task,
                                              (uint64_t)addr,
                                              (uint64_t)size,
                                              (uint64_t)data,
                                              &out64);
    if (outsize) *outsize = (vm_size_t)out64;
    uintptr_t base = QZQXTBase();
    if (base && kr == KERN_SUCCESS) {
        uintptr_t site = base + QZ_SITE_OFF;
        if (addr <= site && site + 4 <= addr + size) {
            uint32_t *p = (uint32_t *)(data + (site - addr));
            uint32_t cur = *p;
            gHits++;
            if (cur == QZ_NEW_WORD) {
                *p = QZ_ORIG_WORD;      /* 把补丁"还原"给它看 */
                if (!gFound) { gFound = YES; QZAdd(@"!! HIT: 已把 4 字节还原成原指令 (第%d次)", gHits); }
            } else {
                if (gHits < 20) QZAdd(@"hit site cur=%08X", cur);
            }
        } else if (addr >= base && addr < base + 0x2000000 && size > 1024) {
            if (gHits < 30) QZAdd(@"read qxt off=0x%lx len=%lu", (unsigned long)(addr - base), (unsigned long)size);
        }
    }
    return kr;
}

#define QZ_INTERPOSE(repl, orig) \
    __attribute__((used)) static struct { const void *r; const void *o; } \
    _qz_ip_##orig __attribute__((section("__DATA,__interpose"))) = \
        { (const void *)(unsigned long)&repl, (const void *)(unsigned long)&orig };

QZ_INTERPOSE(z_vm_read, vm_read_overwrite)

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZAdd(@"QZ21 ctor vm_read_overwrite hooked, qxt_base=0x%lx", (unsigned long)QZQXTBase());
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                       dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            for (int i = 0; i < 200; i++) {
                gBeat = i;
                @autoreleasepool {
                    NSMutableString *s = [NSMutableString stringWithFormat:@"QZ21 beat=%d hits=%d found=%d\n",
                                          gBeat, gHits, gFound];
                    [s appendString:gLog ?: @""];
                    QZClip(s);
                }
                usleep(500000);
            }
        });
    }
}
