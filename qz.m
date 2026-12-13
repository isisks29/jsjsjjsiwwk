// ===== qz.m  v78  (2026-12-13) =====
// 目标：把 kuni 的"功能逻辑"挖出来 —— 它每个功能都对应一个 NCFSpec
//   NCFSpec 里写着：className / fieldName / 偏移 / 写入类型 / 数值 / 校验容差
//   也就是"改哪个类的哪个字段、偏移多少、写什么值"——这就是全部功能逻辑
//
// 做法：
//   1) 拦截 -[NCFCtrl initWithSpec:]，把每个 spec 的全部字段打到剪贴板
//   2) 读沙盒里的 ncg.log / rpc_diag.log（它自己的诊断日志）
//   3) 顺便把 NSUserDefaults 里 recipe 相关键打出来
// 首行日志应为：QZ78 ctor
// ===================================

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dispatch/dispatch.h>

static NSMutableString *gLog = nil;
static void QZClip(void);
static void QZAdd(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    if (!gLog) gLog = [NSMutableString new];
    if (gLog.length < 400000) { [gLog appendString:s]; [gLog appendString:@"\n"]; }
    QZClip();
}
static void QZClip(void) { @try { [UIPasteboard generalPasteboard].string = gLog; } @catch (NSException *e) {} }

// 把 NCFSpec 的所有属性读出来
static void QZDumpSpec(id spec) {
    if (!spec) return;
    NSMutableString *s = [NSMutableString stringWithFormat:@"[SPEC] %@", NSStringFromClass([spec class])];
    NSArray *fields = @[@"key", @"label", @"className", @"fieldName", @"fieldPath",
                        @"offsets", @"writeType", @"writeI32", @"writeF32",
                        @"verifyEnabled", @"verifyTolerance", @"moduleName",
                        @"invokeClass", @"invokeMethod", @"recipe", @"saveOnly", @"oneShot"];
    for (NSString *f in fields) {
        @try {
            id v = [spec valueForKey:f];
            if (v) [s appendFormat:@"\n   %@ = %@", f, v];
        } @catch (NSException *e) {}
    }
    QZAdd(@"%@", s);
}

static IMP o_initWithSpec;
static id z_initWithSpec(id self, SEL _cmd, id spec) {
    QZDumpSpec(spec);
    return ((id (*)(id, SEL, id))o_initWithSpec)(self, _cmd, spec);
}

static void QZDumpFile(NSString *name) {
    NSString *p = [NSHomeDirectory() stringByAppendingPathComponent:[@"Documents/" stringByAppendingString:name]];
    NSData *d = [NSData dataWithContentsOfFile:p];
    if (!d.length) { QZAdd(@"=== %@ : 不存在 ===", name); return; }
    NSUInteger n = MIN(d.length, 6000);
    NSData *sub = [d subdataWithRange:NSMakeRange(d.length - n, n)];
    NSString *s = [[NSString alloc] initWithData:sub encoding:NSUTF8StringEncoding];
    QZAdd(@"=== %@ (尾 %lu 字节) ===\n%@", name, (unsigned long)n, s ?: @"(bin)");
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZAdd(@"QZ78 ctor");

        Class ctrl = NSClassFromString(@"NCFCtrl");
        if (ctrl) {
            Method m = class_getInstanceMethod(ctrl, @selector(initWithSpec:));
            if (m) { o_initWithSpec = method_getImplementation(m);
                     method_setImplementation(m, (IMP)z_initWithSpec);
                     QZAdd(@"已接管 NCFCtrl initWithSpec:"); }
        } else QZAdd(@"NCFCtrl 不存在");

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(12 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            @autoreleasepool {
                QZDumpFile(@"ncg.log");
                QZDumpFile(@"rpc_diag.log");
            }
        });
    }
}
