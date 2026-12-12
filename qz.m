// qz.m v45 —— kuni：把 NCGPanel 放进一个我们自己的高层窗口里显示出来
//
// v44 的收获：SSPanel / ZPPanel / RSPanel / SJPanel / SLPanel / PaoPanel / JHW_v9a
// 这些 120x120 的窗口全都亮了 —— 它们就是各个"宏按钮"。
// 但面板本体（NCGPanel，带 2 个 UISlider + 8 个 UIButton 的那个）没出现。
//
// 原因：v43 里它之所以出现，是因为我 [[NCGPanel alloc] initWithFrame:] 了一次；
// v44 没再创建，自然就没有。而且它是被当作 subview 塞进主窗口的，
// 一个本该独立成窗的界面被塞进游戏窗口，层级和布局都不对。
//
// v45：自己开一个高层 UIWindow，把 NCGPanel 放进去，并把它里面所有控件的
//      类名 / 标题 / 当前值全打出来 —— 这样就能看到全部功能项。
//
// 编译：
//   xcrun -sdk iphoneos clang -arch arm64 -dynamiclib -O0 -g0 -mios-version-min=13.0 \
//     -framework Foundation -framework UIKit -fobjc-arc -o qz.dylib qz.m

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

static void QZShowPanel(void) {
    @autoreleasepool {
        Class pc = NSClassFromString(@"NCGPanel");
        QZAdd(@"=== NCGPanel = %@ ===", pc ? @"found" : @"nil");
        if (!pc) return;

        UIWindow *w = [[UIWindow alloc] initWithFrame:CGRectMake(0, 100, 1080, 620)];
        w.windowLevel = 2100;
        w.backgroundColor = [UIColor colorWithWhite:0.05 alpha:0.92];
        w.hidden = NO;
        gPanelWin = w;

        id panel = nil;
        @try {
            panel = [[pc alloc] initWithFrame:w.bounds];
        } @catch (NSException *e) { QZAdd(@"init 异常 %@", e); }
        if (!panel) { QZAdd(@"panel=nil"); return; }

        if ([panel isKindOfClass:[UIView class]]) {
            UIView *pv = (UIView *)panel;
            pv.frame = w.bounds;
            [w addSubview:pv];
            @try {
                if ([pv respondsToSelector:@selector(applyUI)]) [(id)pv performSelector:@selector(applyUI)];
                if ([pv respondsToSelector:@selector(refreshViewLabels)]) [(id)pv performSelector:@selector(refreshViewLabels)];
            } @catch (NSException *e) { QZAdd(@"applyUI 异常 %@", e); }
            QZAdd(@"--- 面板里的控件 ---");
            QZDumpCtl(pv, 1);
        } else {
            QZAdd(@"NCGPanel 不是 UIView，它是 %@", NSStringFromClass([panel class]));
        }
    }
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZAdd(@"QZ45 ctor");
        Class ac = NSClassFromString(@"AuthCore");
        if (ac) {
            Method m = class_getClassMethod(ac, @selector(isFeatureEnabled:));
            if (m) { method_setImplementation(m, (IMP)z_isFeatureEnabled); QZAdd(@"AuthCore 已接管"); }
        }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(12 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ QZShowPanel(); });
    }
}
