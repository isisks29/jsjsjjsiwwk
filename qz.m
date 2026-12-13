// ===== qz.m  v58  (2026-12-13)  切到有数据的页(按键/合球) 并测标签点击 =====
// 作用：kuni —— 把 TBPopup 真正拼起来
//   发现：popup.subviews == 0，但它的 ivar _contentRoot 里其实已经有整套 UI
//        （_rail 5 个标签按钮 / _mainCol / _pageContainer / _pageVBox ...），
//        只是 _contentRoot 从来没被 addSubview 到 popup 上。
//   做法：KVC 取出 contentRoot → 挂上去 → 设 _curPage → rebuildPage
//   另外：不再用全屏 UIWindow（那会挡住游戏），直接挂到 keyWindow 的固定区域。
// 首行日志应为：QZ58 ctor
// ===================================

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dispatch/dispatch.h>

static NSMutableString *gLog = nil;
static UIView *gPanel = nil;
static NSMutableArray *gButtons = nil;

static void QZClip(void);

static void QZAdd(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    if (!gLog) gLog = [NSMutableString new];
    if (gLog.length < 200000) { [gLog appendString:s]; [gLog appendString:@"\n"]; }
    static int flush = 0;
    if (++flush % 8 == 0) QZClip();
}
static void QZClip(void) { @try { [UIPasteboard generalPasteboard].string = gLog; } @catch (NSException *e) {} }

static BOOL z_isFeatureEnabled(id self, SEL _cmd, NSString *key) {
    if (gLog.length < 30000) QZAdd(@"[FEATURE] %@", key);
    return YES;
}

@interface NSObject (QZTB)
- (instancetype)initWithFrame:(CGRect)frame specs:(id)specs;
@end

static void QZDump(UIView *v, int d, NSMutableString *out) {
    if (!v || d > 9) return;
    NSMutableString *pad = [NSMutableString string];
    for (int i = 0; i < d; i++) [pad appendString:@" "];
    NSString *ex = @"";
    if ([v isKindOfClass:[UIButton class]]) {
        ex = [NSString stringWithFormat:@"  [btn] %@",
              [(UIButton *)v titleForState:UIControlStateNormal] ?: @"?"];
        [gButtons addObject:v];
    } else if ([v isKindOfClass:[UISwitch class]]) {
        ex = [NSString stringWithFormat:@"  [sw] %d", (int)((UISwitch *)v).isOn];
    } else if ([v isKindOfClass:[UISlider class]]) {
        ex = [NSString stringWithFormat:@"  [slider] %.2f", ((UISlider *)v).value];
    } else if ([v isKindOfClass:[UILabel class]]) {
        NSString *t = ((UILabel *)v).text;
        if (t.length) ex = [NSString stringWithFormat:@"  [txt] %@", t];
    }
    CGRect f = v.frame;
    [out appendFormat:@"%@%@%.0fx%.0f%@\n", pad, NSStringFromClass([v class]), f.size.width, f.size.height, ex];
    for (UIView *c in v.subviews) QZDump(c, d + 1, out);
}

static void QZHarvest(NSString *tag) {
    @autoreleasepool {
        gButtons = [NSMutableArray array];
        NSMutableString *o = [NSMutableString stringWithFormat:@"=== %@ ===", tag];
        if (gPanel) QZDump(gPanel, 0, o);
        QZAdd(@"%@", o);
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
        QZAdd(@"=== TBM=%@ TBP=%@ ===", TBM?@"y":@"n", TBP?@"y":@"n");
        if (!TBM || !TBP) { QZClip(); return; }

        id specs = nil;
        @try { specs = [TBM performSelector:@selector(specs)]; } @catch (NSException *e) {}
        QZAdd(@"specs count=%lu", (unsigned long)[(NSArray *)specs count]);

        id popup = nil;
        @try { popup = [[TBP alloc] initWithFrame:CGRectMake(0, 0, 980, 680) specs:specs]; }
        @catch (NSException *e) { QZAdd(@"init 异常 %@", e); }
        QZAdd(@"popup=%@", popup ? NSStringFromClass([popup class]) : @"nil");
        if (![popup isKindOfClass:[UIView class]]) { QZClip(); return; }

        UIView *pv = (UIView *)popup;
        gPanel = pv;

        // ★ 关键：把 ivar 里现成的 contentRoot 挂到 popup 上
        UIView *root = nil;
        @try { root = [popup valueForKey:@"contentRoot"]; } @catch (NSException *e) { QZAdd(@"contentRoot 取不到"); }
        if (root) {
            root.frame = pv.bounds;
            [pv addSubview:root];
            QZAdd(@"contentRoot 已挂上，frame=%@", NSStringFromCGRect(root.frame));
        }

        // 设置当前页并重建
        @try { [popup setValue:@0 forKey:@"curPage"]; } @catch (NSException *e) {}
        @try {
            if ([popup respondsToSelector:@selector(rebuildPage)]) {
                QZAdd(@"→ rebuildPage");
                [(id)popup performSelector:@selector(rebuildPage)];
            }
            if ([popup respondsToSelector:@selector(applyTabSelection)]) {
                QZAdd(@"→ applyTabSelection");
                [(id)popup performSelector:@selector(applyTabSelection)];
            }
        } @catch (NSException *e) { QZAdd(@"rebuild 异常 %@", e); }

        @try {
            UIScrollView *sc = [popup valueForKey:@"pageContainer"];
            QZAdd(@"pageContainer contentSize=%@ subviews=%lu",
                  NSStringFromCGSize(sc.contentSize), (unsigned long)sc.subviews.count);
            UIStackView *vb = [popup valueForKey:@"pageVBox"];
            QZAdd(@"pageVBox subviews=%lu", (unsigned long)vb.subviews.count);
            NSArray *rail = [popup valueForKey:@"railBtns"];
            NSMutableString *t = [NSMutableString stringWithString:@"railBtns="];
            for (UIButton *b in rail) [t appendFormat:@"[%@]", [b titleForState:UIControlStateNormal] ?: @"?"];
            QZAdd(@"%@", t);
        } @catch (NSException *e) { QZAdd(@"读 ivar 异常 %@", e); }

        // 挂到 keyWindow 的固定区域（不再全屏，避免挡住游戏）
        UIWindow *kw = QZKeyWin();
        if (kw) {
            pv.frame = CGRectMake(40, 60, 1000, 700);
            pv.backgroundColor = [UIColor colorWithWhite:0 alpha:0.85];
            pv.layer.cornerRadius = 12;
            pv.clipsToBounds = YES;
            [kw addSubview:pv];
            QZAdd(@"已挂到 keyWindow %@", NSStringFromClass([kw class]));

            // ★ 强制可见：contentRoot 原始 alpha 是 0，不点亮就什么都看不见
            QZAdd(@"alpha before: popup=%.2f root=%.2f",
                  pv.alpha, root ? root.alpha : -1);
            pv.hidden = NO;
            pv.alpha = 1.0;
            if (root) {
                root.hidden = NO;
                root.alpha = 1.0;
                root.backgroundColor = [UIColor colorWithWhite:0.08 alpha:0.92];
            }
            [pv layoutIfNeeded];
            QZAdd(@"alpha after : popup=%.2f root=%.2f",
                  pv.alpha, root ? root.alpha : -1);

            // 把合球球（JHBasketWindow）也打开
            @try {
                Class TBM2 = NSClassFromString(@"TBManager");
                id mgr = [TBM2 new];
                SEL sv = NSSelectorFromString(@"setBasketVisible:");
                if ([mgr respondsToSelector:sv]) {
                    NSMethodSignature *sg = [mgr methodSignatureForSelector:sv];
                    NSInvocation *iv = [NSInvocation invocationWithMethodSignature:sg];
                    [iv setTarget:mgr]; [iv setSelector:sv];
                    BOOL yes = YES;
                    [iv setArgument:&yes atIndex:2];
                    [iv invoke];
                    QZAdd(@"已调用 setBasketVisible:YES");
                } else {
                    QZAdd(@"没有 setBasketVisible:");
                }
                SEL bs = NSSelectorFromString(@"basket");
                if ([mgr respondsToSelector:bs]) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Warc-performSelector-leaks"
                    id bk = [mgr performSelector:bs];
#pragma clang diagnostic pop
                    if ([bk isKindOfClass:[UIView class]]) {
                        UIView *bv = (UIView *)bk;
                        bv.hidden = NO; bv.alpha = 1.0;
                        if (!bv.superview) [kw addSubview:bv];
                        QZAdd(@"basket 已打开: %@", NSStringFromClass([bv class]));
                    }
                }
            } @catch (NSException *e) { QZAdd(@"basket 异常 %@", e); }
        }

        // 触摸命中诊断
        @try {
            UIView *r = root;
            UIView *cur = r;
            while (cur) { cur.userInteractionEnabled = YES; cur = cur.superview; }
            pv.userInteractionEnabled = YES;

            CGPoint pInWin = CGPointMake(pv.frame.origin.x + 300, pv.frame.origin.y + 200);
            UIView *hit = [kw hitTest:pInWin withEvent:nil];
            QZAdd(@"hitTest at %@ -> %@", NSStringFromCGPoint(pInWin), hit ? NSStringFromClass([hit class]) : @"nil");
            QZAdd(@"popup.userInteractionEnabled=%d hidden=%d alpha=%.2f window=%@",
                  (int)pv.userInteractionEnabled, (int)pv.hidden, pv.alpha,
                  pv.window ? NSStringFromClass([pv.window class]) : @"nil");
            // 页面行里到底有没有控件
            UIScrollView *sc = [popup valueForKey:@"pageContainer"];
            QZAdd(@"pageContainer subviews=%lu 内容高度=%.0f",
                  (unsigned long)sc.subviews.count, sc.contentSize.height);
        } @catch (NSException *e) { QZAdd(@"命中诊断异常 %@", e); }

        // ★ 逐页体检：每页设 curPage → rebuildPage → 看数据和行数
        @try {
            UIScrollView *sc = [popup valueForKey:@"pageContainer"];
            UIScrollView *pc = sc;
            for (int pg = 0; pg < 5; pg++) {
                @autoreleasepool {
                    @try { [popup setValue:@(pg) forKey:@"curPage"]; } @catch (NSException *e) {}
                    @try { [(id)popup performSelector:@selector(rebuildPage)]; } @catch (NSException *e) {}
                    NSArray *cps = nil;
                    @try { cps = [popup valueForKey:@"currentPageSpecs"]; } @catch (NSException *e) {}
                    NSUInteger rows = 0, cells = 0;
                    for (UIView *v in pc.subviews) {
                        for (UIView *a in v.subviews) {
                            for (UIView *b in a.subviews) {
                                if ([b isKindOfClass:[UIStackView class]]) {
                                    rows++;
                                    cells += b.subviews.count;
                                }
                            }
                        }
                    }
                    QZAdd(@"[PAGE %d] currentPageSpecs=%lu rows=%lu cells=%lu contentH=%.0f",
                          pg, (unsigned long)cps.count, (unsigned long)rows,
                          (unsigned long)cells, pc.contentSize.height);
                    // 第一行里到底有什么
                    for (UIView *v in pc.subviews) {
                        for (UIView *a in v.subviews) {
                            for (UIView *b in a.subviews) {
                                if ([b isKindOfClass:[UIStackView class]] && b.subviews.count == 0) {
                                    QZAdd(@"   空行 %@", NSStringFromClass([b class]));
                                }
                                break;
                            }
                            break;
                        }
                        break;
                    }
                }
            }
            // ★ 切到第 2 页（按键管理，currentPageSpecs=3），这里才有真控件
            @try { [popup setValue:@2 forKey:@"curPage"]; } @catch (NSException *e) {}
            @try { [(id)popup performSelector:@selector(rebuildPage)]; } @catch (NSException *e) {}
            @try { [(id)popup performSelector:@selector(applyTabSelection)]; } @catch (NSException *e) {}
            QZAdd(@"已切到第2页(按键管理)");
        } @catch (NSException *e) { QZAdd(@"逐页体检异常 %@", e); }

        QZHarvest(@"挂载后");
        QZClip();

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.5 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            @autoreleasepool {
                [gPanel layoutIfNeeded];
                QZHarvest(@"1.5s 后");
                QZClip();
                // 模拟点「合球管理」标签
                @try {
                    id pp = gPanel;
                    NSArray *rail = [pp valueForKey:@"railBtns"];
                    QZAdd(@"railBtns=%lu", (unsigned long)rail.count);
                    if (rail.count >= 4) {
                        UIButton *b = rail[3];
                        QZAdd(@"点标签: %@", [b titleForState:UIControlStateNormal] ?: @"(容器)");
                        [b sendActionsForControlEvents:UIControlEventTouchUpInside];
                        @try { [(id)pp performSelector:@selector(rebuildPage)]; } @catch (NSException *e) {}
                        QZHarvest(@"点合球管理后");
                        QZClip();
                    }
                } @catch (NSException *e) { QZAdd(@"点标签异常 %@", e); }
            }
        });
    }
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZAdd(@"QZ58 ctor");
        Class ac = NSClassFromString(@"AuthCore");
        if (ac) {
            Method m = class_getClassMethod(ac, @selector(isFeatureEnabled:));
            if (m) { method_setImplementation(m, (IMP)z_isFeatureEnabled); QZAdd(@"AuthCore 已接管"); }
        }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ QZRun(); });
    }
    }
