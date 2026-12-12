// qz.m v6 —— 直接 hook UIAlertController / UIAlertAction，并把调用栈一起抓下来
//
// v5 的结论：hook NSString 构造入口只能捞到游戏自己的 ASCII 字符串，
// 卡密弹窗那几个中文根本不走那些入口（应该是 CFString 常量 / 别的路径）。
//
// v6：
//   1) hook +[UIAlertController alertControllerWithTitle:message:preferredStyle:]
//      hook -[UIAlertController setTitle:] / setMessage:
//      hook +[UIAlertAction actionWithTitle:style:handler:]
//      hook -[UITextField setPlaceholder:]
//      —— 弹窗上显示什么，这里就能拿到什么，跟字符串怎么造出来的无关
//   2) 每次捕获都记一条调用栈（返回地址），并输出 qxt 的镜像基址
//      —— 有了地址就能反推是 qxt 里哪段代码弹的窗，从而定位卡密校验点
//
// 编译：
//   xcrun --sdk iphoneos clang -arch arm64 -dynamiclib -O0 -g0 -mios-version-min=13.0 \
//     -framework Foundation -framework UIKit -framework Security -fobjc-arc -o qz.dylib qz.m

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <dispatch/dispatch.h>

static NSMutableString *gLog = nil;
static NSMutableString *gHits = nil;
static NSUInteger gHitCount = 0;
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

// 把调用栈打成一串地址（低 40 位，去掉 arm64e 的 PAC 位）
static NSString *QZBacktrace(void) {
    NSArray *a = [NSThread callStackReturnAddresses];
    NSMutableString *s = [NSMutableString string];
    NSUInteger n = MIN(a.count, 24);
    for (NSUInteger i = 0; i < n; i++) {
        unsigned long long v = [a[i] unsignedLongLongValue] & 0xFFFFFFFFFFULL;
        [s appendFormat:@"%llx ", v];
    }
    return s;
}

static void QZHit(NSString *fmt, ...) {
    if (gBusy) return;
    gBusy = YES;
    @try {
        va_list ap; va_start(ap, fmt);
        NSString *line = [[NSString alloc] initWithFormat:fmt arguments:ap];
        va_end(ap);
        if (!gHits) gHits = [NSMutableString new];
        [gHits appendString:line];
        [gHits appendString:@"\n  BT: "];
        [gHits appendString:QZBacktrace()];
        [gHits appendString:@"\n"];
        gHitCount++;
    } @catch (NSException *e) { }
    gBusy = NO;
}

#pragma mark - hooks

static IMP o_alertCreate, o_alertSetTitle, o_alertSetMsg, o_actionCreate, o_tfPlaceholder;

static id z_alertCreate(id self, SEL _cmd, NSString *title, NSString *msg, NSInteger style) {
    QZHit(@"[ALERT] title=%@ | msg=%@", title, msg);
    return ((id (*)(id, SEL, NSString *, NSString *, NSInteger))o_alertCreate)(self, _cmd, title, msg, style);
}
static void z_alertSetTitle(id self, SEL _cmd, NSString *t) {
    QZHit(@"[ALERT.setTitle] %@", t);
    ((void (*)(id, SEL, NSString *))o_alertSetTitle)(self, _cmd, t);
}
static void z_alertSetMsg(id self, SEL _cmd, NSString *m) {
    QZHit(@"[ALERT.setMessage] %@", m);
    ((void (*)(id, SEL, NSString *))o_alertSetMsg)(self, _cmd, m);
}
static id z_actionCreate(id self, SEL _cmd, NSString *t, NSInteger style, id handler) {
    QZHit(@"[ACTION] %@", t);
    return ((id (*)(id, SEL, NSString *, NSInteger, id))o_actionCreate)(self, _cmd, t, style, handler);
}
static void z_tfPlaceholder(id self, SEL _cmd, NSString *p) {
    QZHit(@"[PLACEHOLDER] %@", p);
    ((void (*)(id, SEL, NSString *))o_tfPlaceholder)(self, _cmd, p);
}

static void QZSwz(Class cls, SEL sel, IMP newImp, IMP *orig, BOOL clsMethod) {
    if (!cls) return;
    Method m = clsMethod ? class_getClassMethod(cls, sel) : class_getInstanceMethod(cls, sel);
    if (!m) return;
    *orig = method_getImplementation(m);
    method_setImplementation(m, newImp);
}

static void QZInstallHooks(void) {
    Class AC = NSClassFromString(@"UIAlertController");
    Class AA = NSClassFromString(@"UIAlertAction");
    Class TF = NSClassFromString(@"UITextField");
    QZSwz(AC, @selector(alertControllerWithTitle:message:preferredStyle:), (IMP)z_alertCreate, &o_alertCreate, YES);
    QZSwz(AC, @selector(setTitle:), (IMP)z_alertSetTitle, &o_alertSetTitle, NO);
    QZSwz(AC, @selector(setMessage:), (IMP)z_alertSetMsg, &o_alertSetMsg, NO);
    QZSwz(AA, @selector(actionWithTitle:style:handler:), (IMP)z_actionCreate, &o_actionCreate, YES);
    QZSwz(TF, @selector(setPlaceholder:), (IMP)z_tfPlaceholder, &o_tfPlaceholder, NO);
    QZLog(@"hooks alertCreate=%d setTitle=%d setMsg=%d action=%d placeholder=%d",
          o_alertCreate != NULL, o_alertSetTitle != NULL, o_alertSetMsg != NULL,
          o_actionCreate != NULL, o_tfPlaceholder != NULL);
}

#pragma mark - 镜像表

static NSString *QZImages(void) {
    NSMutableString *s = [NSMutableString string];
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n && i < 60; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        if (!strstr(name, ".app/")) continue;
        const void *h = _dyld_get_image_header(i);
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        [s appendFormat:@"IMG %u base=%p slide=%lx %s\n", i, h, (long)slide, name];
    }
    return s;
}

static void QZDump(NSString *tag) {
    NSMutableString *all = [NSMutableString string];
    [all appendString:gLog ?: @""];
    [all appendFormat:@"%@ hits=%lu\n", tag, (unsigned long)gHitCount];
    [all appendString:QZImages()];
    [all appendString:@"---- UI ----\n"];
    [all appendString:gHits ?: @"(none)\n"];
    QZSetClip(all);
    @try { [all writeToFile:QZDocPath(@"qz_ui.txt") atomically:YES encoding:NSUTF8StringEncoding error:nil]; }
    @catch (NSException *e) { }
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZLog(@"QZ1 ctor %s", __DATE__);
        QZInstallHooks();
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(8 * NSEC_PER_SEC)),
                       dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            @autoreleasepool { QZDump(@"QZ2 t=8s"); }
        });
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(30 * NSEC_PER_SEC)),
                       dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            @autoreleasepool { QZDump(@"QZ3 t=30s"); }
        });
    }
}
