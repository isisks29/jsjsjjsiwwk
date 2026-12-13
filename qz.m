



// ===== qz.m  v67  (2026-12-13) =====
// kuni：面板已能显示，但触摸送不进去 —— 改用"输入桥"自己转发点击/拖动
//   1) TBPopup 是 UIWindow，按窗口显示（level 2100）
//   2) 在内容上盖一层透明视图，自己接管 点击/拖动
//   3) 点到哪个控件，就用代码触发它的动作（开关翻转 / 按钮 TouchUpInside / 滑条改值）
// 首行日志应为：QZ67 ctor
// 日志只保留 6 行结果，不再打印控件清单
// ===================================

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <dispatch/dispatch.h>

static NSMutableString *gLog = nil;
static UIView *gRoot = nil;        // contentRoot
static UIView *gOverlay = nil;     // 我们的输入桥
static UISlider *gDragSlider = nil;

static void QZClip(void);
static void QZAdd(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    if (!gLog) gLog = [NSMutableString new];
    [gLog appendString:s]; [gLog appendString:@"\n"];
    QZClip();
}
static void QZClip(void) { @try { [UIPasteboard generalPasteboard].string = gLog; } @catch (NSException *e) {} }

static BOOL z_isFeatureEnabled(id self, SEL _cmd, NSString *key) { return YES; }

@interface NSObject (QZTB)
- (instancetype)initWithFrame:(CGRect)frame specs:(id)specs;
@end

// 在 root 里找某个点上的 UIControl
static UIControl *QZControlAt(CGPoint pInRoot) {
    gOverlay.hidden = YES;
    UIView *hit = [gRoot hitTest:pInRoot withEvent:nil];
    gOverlay.hidden = NO;
    UIView *cur = hit;
    while (cur && cur != gRoot) {
        if ([cur isKindOfClass:[UIControl class]]) return (UIControl *)cur;
        cur = cur.superview;
    }
    return nil;
}

@interface QZBridge : NSObject
@end

@implementation QZBridge
- (void)onTap:(UITapGestureRecognizer *)g {
    CGPoint p = [g locationInView:gRoot];
    UIControl *c = QZControlAt(p);
    if (!c) { QZAdd(@"[tap] 该位置无控件"); return; }
    if ([c isKindOfClass:[UISwitch class]]) {
        UISwitch *sw = (UISwitch *)c;
        sw.on = !sw.isOn;
        [sw sendActionsForControlEvents:UIControlEventValueChanged];
        QZAdd(@"[tap] 开关 -> %d", (int)sw.isOn);
    } else if ([c isKindOfClass:[UIButton class]]) {
        [(UIButton *)c sendActionsForControlEvents:UIControlEventTouchUpInside];
        QZAdd(@"[tap] 按钮 %@", [(UIButton *)c titleForState:UIControlStateNormal] ?: @"?");
    } else if ([c isKindOfClass:[UISlider class]]) {
        UISlider *sl = (UISlider *)c;
        sl.value = sl.minimumValue + (sl.maximumValue - sl.minimumValue) * 0.5;
        [sl sendActionsForControlEvents:UIControlEventValueChanged];
        QZAdd(@"[tap] 滑条 -> %.1f", sl.value);
    }
}

- (void)onPan:(UIPanGestureRecognizer *)g {
    CGPoint p = [g locationInView:gRoot];
    if (g.state == UIGestureRecognizerStateBegan) {
        UIControl *c = QZControlAt(p);
        gDragSlider = [c isKindOfClass:[UISlider class]] ? (UISlider *)c : nil;
        QZAdd(@"[drag] 开始 %@", gDragSlider ? @"滑条" : @"无");
    }
    if (gDragSlider) {
        CGPoint q = [g locationInView:gDragSlider];
        CGFloat w = gDragSlider.bounds.size.width;
        if (w > 1) {
            CGFloat r = MAX(0, MIN(1, q.x / w));
            gDragSlider.value = gDragSlider.minimumValue +
                (gDragSlider.maximumValue - gDragSlider.minimumValue) * r;
            [gDragSlider sendActionsForControlEvents:UIControlEventValueChanged];
        }
    }
    if (g.state == UIGestureRecognizerStateEnded ||
        g.state == UIGestureRecognizerStateCancelled) {
        if (gDragSlider) QZAdd(@"[drag] 结束 -> %.1f", gDragSlider.value);
        gDragSlider = nil;
    }
}
@end

static QZBridge *gBridge = nil;

static UIWindow *QZKeyWin(void) {
    UIApplication *app = [UIApplication sharedApplication];
    for (UIWindow *w in app.windows) if (w.isKeyWindow) return w;
    return app.windows.firstObject;
}

static void QZRun(void) {
    @autoreleasepool {
        Class TBM = NSClassFromString(@"TBManager");
        Class TBP = NSClassFromString(@"TBPopup");
        if (!TBM || !TBP) { QZAdd(@"类缺失"); return; }

        id specs = nil;
        @try { specs = [TBM performSelector:@selector(specs)]; } @catch (NSException *e) {}
        id popup = [[TBP alloc] initWithFrame:CGRectMake(20, 50, 1040, 720) specs:specs];
        if (![popup isKindOfClass:[UIView class]]) { QZAdd(@"popup nil"); return; }

        UIView *pv = (UIView *)popup;
        UIView *root = nil;
        @try { root = [popup valueForKey:@"contentRoot"]; } @catch (NSException *e) {}
        if (!root) { QZAdd(@"contentRoot nil"); return; }
        gRoot = root;
        root.frame = pv.bounds;
        [pv addSubview:root];

        @try { [popup setValue:@2 forKey:@"curPage"]; } @catch (NSException *e) {}
        @try { [(id)popup performSelector:@selector(rebuildPage)]; } @catch (NSException *e) {}
        @try { [(id)popup performSelector:@selector(applyTabSelection)]; } @catch (NSException *e) {}

        root.hidden = NO; root.alpha = 1.0;
        root.backgroundColor = [UIColor colorWithWhite:0.08 alpha:0.94];
        for (NSString *k in @[@"fxView", @"secureCanvas"]) {
            @try { UIView *d = [popup valueForKey:k]; if ([d isKindOfClass:[UIView class]]) d.userInteractionEnabled = NO; }
            @catch (NSException *e) {}
        }

        // 窗口
        if ([popup isKindOfClass:[UIWindow class]]) {
            UIWindow *pw = (UIWindow *)popup;
            pw.frame = CGRectMake(20, 50, 1040, 720);
            pw.windowLevel = 2100;
            pw.hidden = NO;
            pw.alpha = 1.0;
            [pw layoutIfNeeded];
            root.frame = pw.bounds;
            // 关键：v62 能显示，就是因为它被当成子视图挂进了 keyWindow，
            // 这里两种方式都做一遍（窗口 + 挂到 keyWindow）
            UIWindow *kw = QZKeyWin();
            if (kw && pw.superview == nil) {
                [kw addSubview:pw];
                QZAdd(@"已同时挂到 keyWindow");
            }
            QZAdd(@"窗口 frame=%@ 父视图=%@",
                  NSStringFromCGRect(pw.frame),
                  pw.superview ? NSStringFromClass([pw.superview class]) : @"nil");
        } else if (QZKeyWin()) {
            [QZKeyWin() addSubview:pv];
        }

        // 输入桥：直接挂在 keyWindow 上（触摸只送到 keyWindow，挂在面板里收不到）
        UIWindow *kw2 = QZKeyWin();
        gOverlay = [[UIView alloc] initWithFrame:CGRectMake(20, 50, 1040, 720)];
        gOverlay.backgroundColor = [UIColor clearColor];
        gOverlay.userInteractionEnabled = YES;
        gBridge = [QZBridge new];
        UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc] initWithTarget:gBridge action:@selector(onTap:)];
        UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:gBridge action:@selector(onPan:)];
        [gOverlay addGestureRecognizer:tap];
        [gOverlay addGestureRecognizer:pan];
        if (kw2) {
            [kw2 addSubview:gOverlay];      // ← 关键：挂在 keyWindow 最上层
            QZAdd(@"输入桥挂在 keyWindow: %@", NSStringFromClass([kw2 class]));
        } else {
            [root addSubview:gOverlay];
            QZAdd(@"输入桥退回面板内部");
        }

        [pv layoutIfNeeded];
        root.frame = pv.bounds;
        QZAdd(@"root frame=%@ subviews=%lu", NSStringFromCGRect(root.frame), (unsigned long)root.subviews.count);
        QZAdd(@"QZ67 面板已就绪：窗口=%@ 输入桥=%@",
              [popup isKindOfClass:[UIWindow class]] ? @"UIWindow" : @"UIView",
              gOverlay ? @"on" : @"off");
        QZAdd(@"点一下开关试试；拖动滑条也可以");
    }
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZAdd(@"QZ67 ctor");
        Class ac = NSClassFromString(@"AuthCore");
        if (ac) {
            Method m = class_getClassMethod(ac, @selector(isFeatureEnabled:));
            if (m) method_setImplementation(m, (IMP)z_isFeatureEnabled);
        }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ QZRun(); });
    }
}
