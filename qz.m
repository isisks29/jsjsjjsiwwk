// ===== qz.m  v63  (2026-12-13) =====
// kuni：TBPopup 可能是 UIWindow 子类——按窗口方式显示，而不是当 subview
// 首行日志应为：QZ63 ctor
// ===================================

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dispatch/dispatch.h>

static NSMutableString *gLog = nil;
static UIView *gPanel = nil;

static void QZClip(void);

static void QZAdd(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    if (!gLog) gLog = [NSMutableString new];
    [gLog appendString:s]; [gLog appendString:@"\n"];
    static int f = 0;
    if (++f % 6 == 0) QZClip();
}
static void QZClip(void) {
    @try { [UIPasteboard generalPasteboard].string = gLog; } @catch (NSException *e) {}
}

static BOOL z_isFeatureEnabled(id self, SEL _cmd, NSString *key) { return YES; }

@interface NSObject (QZTB)
- (instancetype)initWithFrame:(CGRect)frame specs:(id)specs;
@end

// 只输出"有意义"的节点：控件、有文字的 label
static void QZDump(UIView *v, int d, NSMutableString *out) {
    if (!v || d > 16) return;
    NSString *cn = NSStringFromClass([v class]);
    NSString *line = nil;
    if ([v isKindOfClass:[UISwitch class]]) {
        line = [NSString stringWithFormat:@"SW  on=%d  %@", (int)((UISwitch *)v).isOn, cn];
    } else if ([v isKindOfClass:[UISlider class]]) {
        line = [NSString stringWithFormat:@"SL  v=%.2f %@", ((UISlider *)v).value, cn];
    } else if ([v isKindOfClass:[UIButton class]]) {
        NSString *t = [(UIButton *)v titleForState:UIControlStateNormal];
        line = [NSString stringWithFormat:@"BTN '%@'  %@", t ?: @"", cn];
    } else if ([v isKindOfClass:[UILabel class]]) {
        NSString *t = ((UILabel *)v).text;
        if (t.length > 0 && t.length < 40)
            line = [NSString stringWithFormat:@"LBL '%@'", t];
    } else if ([v isKindOfClass:[UIScrollView class]]) {
        line = [NSString stringWithFormat:@"SCROLL h=%.0f", ((UIScrollView *)v).contentSize.height];
    }
    if (line) {
        CGRect f = v.frame;
        NSMutableString *pad = [NSMutableString string];
        for (int i = 0; i < d && i < 8; i++) [pad appendString:@" "];
        [out appendFormat:@"%@%@  (%.0f,%.0f %.0fx%.0f)\n", pad, line, f.origin.x, f.origin.y, f.size.width, f.size.height];
    }
    for (UIView *c in v.subviews) QZDump(c, d + 1, out);
}

static void QZDumpAll(NSString *tag) {
    @autoreleasepool {
        NSMutableString *o = [NSMutableString stringWithFormat:@"=== %@ ===", tag];
        if (gPanel) QZDump(gPanel, 0, o);
        QZAdd(@"%@", o);
        QZClip();
    }
}

static UIWindow *QZKeyWin(void) {
    UIApplication *app = [UIApplication sharedApplication];
    for (UIWindow *w in app.windows) if (w.isKeyWindow) return w;
    return app.windows.firstObject;
}

static void QZRun(void) {
    @autoreleasepool {
        Class TBM = NSClassFromString(@"TBManager");
        Class TBP = NSClassFromString(@"TBPopup");
        QZAdd(@"TBM=%@ TBP=%@", TBM?@"y":@"n", TBP?@"y":@"n");
        if (!TBM || !TBP) { QZClip(); return; }

        id specs = nil;
        @try { specs = [TBM performSelector:@selector(specs)]; } @catch (NSException *e) {}
        id popup = nil;
        @try { popup = [[TBP alloc] initWithFrame:CGRectMake(0,0,980,680) specs:specs]; } @catch (NSException *e) {}
        if (![popup isKindOfClass:[UIView class]]) { QZAdd(@"popup nil"); QZClip(); return; }

        UIView *pv = (UIView *)popup;
        gPanel = pv;

        UIView *root = nil;
        @try { root = [popup valueForKey:@"contentRoot"]; } @catch (NSException *e) {}
        if (root) { root.frame = pv.bounds; [pv addSubview:root]; }

        // 直接停在第 2 页（按键管理），这页有 3 条 spec
        @try { [popup setValue:@2 forKey:@"curPage"]; } @catch (NSException *e) {}
        @try { [(id)popup performSelector:@selector(rebuildPage)]; } @catch (NSException *e) {}
        @try { [(id)popup performSelector:@selector(applyTabSelection)]; } @catch (NSException *e) {}

        pv.hidden = NO; pv.alpha = 1.0;
        if (root) { root.hidden = NO; root.alpha = 1.0;
                    root.backgroundColor = [UIColor colorWithWhite:0.08 alpha:0.94]; }

        UIWindow *kw = QZKeyWin();
        BOOL isWin = [popup isKindOfClass:[UIWindow class]];
        QZAdd(@"popup 是 UIWindow? %@", isWin ? @"YES" : @"no");
        if (isWin) {
            // ★ 它自己就是一个窗口：设层级、显示即可（绝不能再 addSubview 到别的窗口）
            UIWindow *pw = (UIWindow *)popup;
            pw.frame = CGRectMake(20, 50, 1040, 720);
            pw.windowLevel = 2100;
            pw.hidden = NO;
            pw.alpha = 1.0;
            QZAdd(@"按窗口显示: level=%.0f", pw.windowLevel);
        } else if (kw) {
            pv.frame = CGRectMake(20, 50, 1040, 720);
            pv.layer.cornerRadius = 10; pv.clipsToBounds = YES;
            [kw addSubview:pv];
            QZAdd(@"按视图挂到 %@", NSStringFromClass([kw class]));
        }

        // 合球球
        @try {
            id mgr = [NSClassFromString(@"TBManager") new];
            SEL bs = NSSelectorFromString(@"basket");
            if ([mgr respondsToSelector:bs]) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Warc-performSelector-leaks"
                id bk = [mgr performSelector:bs];
#pragma clang diagnostic pop
                if ([bk isKindOfClass:[UIView class]]) {
                    UIView *bv = (UIView *)bk;
                    bv.hidden = NO; bv.alpha = 1.0;
                    if (!bv.superview && kw) [kw addSubview:bv];
                    QZAdd(@"basket=%@", NSStringFromClass([bv class]));
                }
            }
        } @catch (NSException *e) { QZAdd(@"basket 异常 %@", e); }

        [pv layoutIfNeeded];

        // ★ 只打开 UIControl，其余保持原样；并把装饰层关掉（它们原本是 NO，
        //    上一版被我全部打开，结果 _fxView 全屏吃掉了所有触摸）
        {
            int on = 0;
            NSMutableArray *st = [NSMutableArray arrayWithObject:pv];
            while (st.count) {
                UIView *v = st.lastObject; [st removeLastObject];
                if ([v isKindOfClass:[UIControl class]]) { v.userInteractionEnabled = YES; on++; }
                for (UIView *c in v.subviews) [st addObject:c];
            }
            QZAdd(@"控件已可交互: %d 个", on);
            NSArray *deco = @[@"fxView", @"secureCanvas", @"vignette"];
            for (NSString *k in deco) {
                @try {
                    UIView *d = [popup valueForKey:k];
                    if ([d isKindOfClass:[UIView class]]) {
                        d.userInteractionEnabled = NO;
                        QZAdd(@"关闭装饰层交互: %@", k);
                    }
                } @catch (NSException *e) {}
            }
        }

        // ★ 触摸/事件体检
        NSMutableArray *sws = [NSMutableArray array];
        NSMutableArray *stack = [NSMutableArray arrayWithObject:pv];
        while (stack.count) {
            UIView *v = stack.lastObject; [stack removeLastObject];
            if ([v isKindOfClass:[UISwitch class]]) [sws addObject:v];
            for (UIView *c in v.subviews) [stack addObject:c];
        }
        QZAdd(@"找到 UISwitch %lu 个", (unsigned long)sws.count);
        for (NSUInteger i = 0; i < sws.count && i < 8; i++) {
            UISwitch *sw = sws[i];
            CGPoint c = [sw convertPoint:CGPointMake(sw.bounds.size.width/2, sw.bounds.size.height/2) toView:kw];
            UIView *hit = [kw hitTest:c withEvent:nil];
            CGPoint inSW = [kw convertPoint:c toView:sw];
            UIView *hit2 = [sw hitTest:inSW withEvent:nil];
            QZAdd(@"SW[%lu] on=%d ui=%d 窗口hit=%@ 自身hit=%@", (unsigned long)i, (int)sw.isOn,
                  (int)sw.userInteractionEnabled,
                  hit ? NSStringFromClass([hit class]) : @"nil",
                  hit2 ? NSStringFromClass([hit2 class]) : @"nil");
        }
        QZAdd(@"（本版不再自动切换开关，避免误改设置）");

        QZDumpAll(@"按键管理页");

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            @autoreleasepool { [gPanel layoutIfNeeded]; QZDumpAll(@"1.5s 后"); }
        });
    }
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZAdd(@"QZ63 ctor");
        Class ac = NSClassFromString(@"AuthCore");
        if (ac) {
            Method m = class_getClassMethod(ac, @selector(isFeatureEnabled:));
            if (m) method_setImplementation(m, (IMP)z_isFeatureEnabled);
        }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ QZRun(); });
    }
}
