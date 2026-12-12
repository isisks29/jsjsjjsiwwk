





// ===== qz.m  v47  (2026-12-13) =====
// 作用：kuni —— 构造真正的五页面板 TBPopup（TBManager.specs）并显示
// 首行日志应为：QZ47 ctor
// ===================================

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dispatch/dispatch.h>

static NSMutableString *gLog = nil;
static UIWindow *gPanelWin = nil;

static void QZAdd(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    if (!gLog) gLog = [NSMutableString new];
    if (gLog.length < 80000) { [gLog appendString:s]; [gLog appendString:@"\n"]; }
    @try { [UIPasteboard generalPasteboard].string = gLog; } @catch (NSException *e) { }
}

static BOOL z_isFeatureEnabled(id self, SEL _cmd, NSString *key) {
    QZAdd(@"[FEATURE] %@ -> YES", key);
    return YES;
}

// 把一个视图树里所有控件的名字/标题/值打出来
static void QZDumpCtl(UIView *v, int d) {
    if (!v || d > 6) return;
    NSMutableString *pad = [NSMutableString string];
    for (int i = 0; i < d; i++) [pad appendString:@"  "];
    NSString *extra = @"";
    if ([v isKindOfClass:[UIButton class]]) {
        UIButton *b = (UIButton *)v;
        extra = [NSString stringWithFormat:@"  title=%@", [b titleForState:UIControlStateNormal] ?: @"(nil)"];
    } else if ([v isKindOfClass:[UISlider class]]) {
        UISlider *s = (UISlider *)v;
        extra = [NSString stringWithFormat:@"  value=%.2f min=%.2f max=%.2f", s.value, s.minimumValue, s.maximumValue];
    } else if ([v isKindOfClass:[UILabel class]]) {
        extra = [NSString stringWithFormat:@"  text=%@", ((UILabel *)v).text ?: @"(nil)"];
    } else if ([v isKindOfClass:[UISwitch class]]) {
        extra = [NSString stringWithFormat:@"  on=%d", (int)((UISwitch *)v).isOn];
    }
    QZAdd(@"%@%@%@", pad, NSStringFromClass([v class]), extra);
    for (UIView *c in v.subviews) QZDumpCtl(c, d + 1);
}

// TBPopup 的 initWithFrame:specs: 是私有方法，头文件里没有，
// ARC 需要知道签名，否则报 no known instance method
@interface NSObject (QZTBPopupInit)
- (instancetype)initWithFrame:(CGRect)frame specs:(id)specs;
@end

static void QZShowTBPopup(void) {
    @autoreleasepool {
        Class TBM = NSClassFromString(@"TBManager");
        Class TBP = NSClassFromString(@"TBPopup");
        QZAdd(@"=== TBManager=%@ TBPopup=%@ ===", TBM?@"y":@"n", TBP?@"y":@"n");
        if (!TBM || !TBP) return;

        id names = nil, keys = nil, hints = nil, specs = nil;
        @try { names = [TBM performSelector:@selector(specs)]; } @catch (NSException *e) {}
        QZAdd(@"specs=%@ count=%lu", NSStringFromClass([specs class]) ?: @"nil",
              (unsigned long)[(NSArray *)names count]);

        @try { id gn = [TBP performSelector:@selector(groupNames)]; QZAdd(@"groupNames=%@", gn); } @catch (NSException *e) { QZAdd(@"groupNames err"); }
        @try { id gk = [TBP performSelector:@selector(groupKeys)]; QZAdd(@"groupKeys=%@", gk); } @catch (NSException *e) { QZAdd(@"groupKeys err"); }

        UIWindow *w = [[UIWindow alloc] initWithFrame:CGRectMake(0, 0, 1080, 810)];
        w.windowLevel = 2100;
        w.backgroundColor = [UIColor colorWithWhite:0.02 alpha:0.95];
        w.hidden = NO;

        id popup = nil;
        @try {
            popup = [[TBP alloc] initWithFrame:CGRectMake(40, 40, 1000, 730) specs:names];
        } @catch (NSException *e) { QZAdd(@"TBPopup init 异常 %@", e); }
        QZAdd(@"popup=%@", popup ? NSStringFromClass([popup class]) : @"nil");
        if ([popup isKindOfClass:[UIView class]]) {
            [w addSubview:(UIView *)popup];
            QZAdd(@"--- TBPopup 控件 ---");
            QZDumpCtl((UIView *)popup, 1);
        }
    }
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZAdd(@"QZ47 ctor");
        Class ac = NSClassFromString(@"AuthCore");
        if (ac) {
            Method m = class_getClassMethod(ac, @selector(isFeatureEnabled:));
            if (m) { method_setImplementation(m, (IMP)z_isFeatureEnabled); QZAdd(@"AuthCore 已接管"); }
        }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(12 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ QZShowTBPopup(); });
    }
}
