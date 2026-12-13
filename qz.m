// ===== qz.m  v80  (2026-12-13) =====
// 一次抓全：把 kuni 里"功能逻辑相关"的类的每一次方法调用都记录下来
//   目标类：NCFSpec / NCFCtrl / NCFResolver / JHOffsetLoader /
//           JHRecipeLoader / JHMemoryRecipes / JHMemoryBridge
// 手法：把这些类的方法 IMP 全换成 _objc_msgForward，在 forwardInvocation: 里
//       打印 selector + 参数 + 返回值，然后临时换回原 IMP 真正执行。
// 首行日志应为：QZ80 ctor
// ===================================

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dispatch/dispatch.h>

extern void _objc_msgForward(void);

static NSMutableString *gLog = nil;
static NSMutableDictionary *gOrig = nil;   // "cls|sel" -> NSValue(IMP)

static void QZClip(void);
static void QZAdd(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    if (!gLog) gLog = [NSMutableString new];
    if (gLog.length < 500000) { [gLog appendString:s]; [gLog appendString:@"\n"]; }
    QZClip();
}
static void QZClip(void) { @try { [UIPasteboard generalPasteboard].string = gLog; } @catch (NSException *e) {} }

static NSString *QZKey(Class c, SEL s) {
    return [NSString stringWithFormat:@"%s|%s", class_getName(c), sel_getName(s)];
}

// 安全的参数打印（只处理对象类型，其余跳过）
static NSString *QZArgs(NSInvocation *inv) {
    NSMethodSignature *sig = inv.methodSignature;
    NSUInteger n = sig.numberOfArguments;
    NSMutableString *s = [NSMutableString string];
    for (NSUInteger i = 2; i < n; i++) {
        const char *t = [sig getArgumentTypeAtIndex:i];
        if (t && t[0] == '@') {
            __unsafe_unretained id arg = nil;
            @try { [inv getArgument:&arg atIndex:i]; } @catch (NSException *e) { continue; }
            if (arg) [s appendFormat:@" %@", [arg description]];
        } else if (t && (t[0] == 'i' || t[0] == 'q' || t[0] == 'I' || t[0] == 'Q' || t[0] == 'B')) {
            long long v = 0;
            @try { [inv getArgument:&v atIndex:i]; } @catch (NSException *e) { continue; }
            [s appendFormat:@" %lld", v];
        }
    }
    return s;
}

static void z_forward(id self, SEL _cmd, NSInvocation *inv) {
    Class cls = object_getClass(self);
    SEL sel = inv.selector;
    NSString *key = QZKey(cls, sel);
    IMP orig = NULL;
    @try { orig = (IMP)[gOrig[key] pointerValue]; } @catch (NSException *e) {}

    QZAdd(@"[CALL] %s %@%@", class_getName(cls), NSStringFromSelector(sel), QZArgs(inv));

    if (!orig) { return; }
    Method m = class_getInstanceMethod(cls, sel);
    if (m) method_setImplementation(m, orig);
    @try { [inv invoke]; } @catch (NSException *e) { QZAdd(@"   !! 异常 %@", e); }
    if (m) method_setImplementation(m, (IMP)_objc_msgForward);

    // 返回值
    const char *rt = inv.methodSignature.methodReturnType;
    if (rt && rt[0] == '@') {
        __unsafe_unretained id r = nil;
        @try { [inv getReturnValue:&r]; } @catch (NSException *e) {}
        if (r) QZAdd(@"   -> %@", [r description]);
    } else if (rt && rt[0] == 'B') {
        BOOL b = 0; @try { [inv getReturnValue:&b]; } @catch (NSException *e) {}
        QZAdd(@"   -> %d", (int)b);
    } else if (rt && (rt[0] == 'q' || rt[0] == 'i')) {
        long long v = 0; @try { [inv getReturnValue:&v]; } @catch (NSException *e) {}
        QZAdd(@"   -> %lld", v);
    }
}

static void QZHookClass(const char *name) {
    Class c = NSClassFromString([NSString stringWithUTF8String:name]);
    if (!c) { QZAdd(@"!! 没有类 %s", name); return; }
    unsigned int n = 0;
    Method *ms = class_copyMethodList(c, &n);
    int hooked = 0;
    for (unsigned int i = 0; i < n; i++) {
        SEL sel = method_getName(ms[i]);
        IMP old = method_getImplementation(ms[i]);
        if (old == (IMP)_objc_msgForward) continue;
        gOrig[QZKey(c, sel)] = [NSValue valueWithPointer:old];
        method_setImplementation(ms[i], (IMP)_objc_msgForward);
        hooked++;
    }
    free(ms);
    class_replaceMethod(c, @selector(forwardInvocation:), (IMP)z_forward, "v@:@");
    QZAdd(@"hook %s : %d 个方法", name, hooked);
}

static void QZDumpFile(NSString *name) {
    NSString *p = [NSHomeDirectory() stringByAppendingPathComponent:[@"Documents/" stringByAppendingString:name]];
    NSData *d = [NSData dataWithContentsOfFile:p];
    if (!d.length) { QZAdd(@"=== %@: 无 ===", name); return; }
    NSUInteger n = MIN(d.length, 4000);
    NSData *sub = [d subdataWithRange:NSMakeRange(d.length - n, n)];
    NSString *s = [[NSString alloc] initWithData:sub encoding:NSUTF8StringEncoding];
    QZAdd(@"=== %@ ===\n%@", name, s ?: @"(bin)");
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZAdd(@"QZ80 ctor");
        gOrig = [NSMutableDictionary dictionary];
        const char *names[] = {"NCFSpec", "NCFCtrl", "NCFResolver",
                               "JHOffsetLoader", "JHRecipeLoader",
                               "JHMemoryRecipes", "JHMemoryBridge"};
        for (int i = 0; i < 7; i++) QZHookClass(names[i]);

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(15 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            @autoreleasepool { QZDumpFile(@"ncg.log"); QZDumpFile(@"rpc_diag.log"); }
        });
    }
}
