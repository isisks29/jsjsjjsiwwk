// qz.m v40 —— 针对 kuni.dylib（AuthCore）
//
// 这个 dylib 没有混淆元数据，类名是真名，而且验证入口一目了然：
//
//     +[AuthCore isFeatureEnabled:]        ← 所有功能开关都问它
//     +[AuthCore deviceID]
//
// 反汇编看，它是：
//     一次栈校验 → 两个反调试辅助函数（返回真就当作"被篡改"，直接返回 NO）
//     → 尾巴跳 0x717e6c 走真正逻辑
//
// 所以我们不碰任何代码页，直接把这个方法换掉：**永远返回 YES**。
// 这是 ObjC 方法交换（只改方法表里的指针），
// 不会触发任何 __TEXT 完整性校验，也不受代码签名限制。
//
// 编译：
//   xcrun --sdk iphoneos clang -arch arm64 -dynamiclib -O0 -g0 -mios-version-min=13.0 \
//     -framework Foundation -framework UIKit -fobjc-arc -o qz.dylib qz.m

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dispatch/dispatch.h>

static NSMutableString *gLog = nil;
static int gCalls = 0;

static void QZAdd(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    if (!gLog) gLog = [NSMutableString new];
    if (gLog.length < 40000) { [gLog appendString:s]; [gLog appendString:@"\n"]; }
}

static void QZClip(void) {
    if (!gLog) return;
    @try { [UIPasteboard generalPasteboard].string = gLog; } @catch (NSException *e) { }
}

// 替换实现：无条件 YES，同时把被问到的功能名记下来
static BOOL z_isFeatureEnabled(id self, SEL _cmd, NSString *key) {
    gCalls++;
    if (gCalls <= 200) QZAdd(@"[FEATURE] %@ -> YES", key);
    return YES;
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        Class ac = NSClassFromString(@"AuthCore");
        if (!ac) {
            QZAdd(@"QZ40 找不到 AuthCore");
            QZClip();
            return;
        }
        Method m = class_getClassMethod(ac, @selector(isFeatureEnabled:));
        if (!m) {
            QZAdd(@"QZ40 找不到 +isFeatureEnabled:");
            QZClip();
            return;
        }
        IMP old = method_getImplementation(m);
        method_setImplementation(m, (IMP)z_isFeatureEnabled);
        QZAdd(@"QZ40 已接管 +[AuthCore isFeatureEnabled:]  原IMP=%p", old);

        double marks[] = {5.0, 10.0, 20.0, 40.0};
        for (int i = 0; i < 4; i++) {
            double t = marks[i];
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(t * NSEC_PER_SEC)),
                           dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
                @autoreleasepool { QZClip(); }
            });
        }
    }
}
