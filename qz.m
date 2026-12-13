
// ===== qz.m  v71  (2026-12-13) =====
// kuni：面板已能显示，但触摸送不进去 —— 改用"输入桥"自己转发点击/拖动
//   1) TBPopup 是 UIWindow，按窗口显示（level 2100）
//   2) 在内容上盖一层透明视图，自己接管 点击/拖动
//   3) 点到哪个控件，就用代码触发它的动作（开关翻转 / 按钮 TouchUpInside / 滑条改值）
// 首行日志应为：QZ71 ctor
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
static id gPopup = nil;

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

// +[AuthCore isFeatureEnabled:] 的签名是 B20@0:8I16 —— 参数是 int，不是字符串！
static BOOL z_isFeatureEnabled(id self, SEL _cmd, uint32_t fid) {
    static int n = 0;
    if (n++ < 40) QZAdd(@"[AUTH] isFeatureEnabled(%u) -> YES", fid);
    return YES;
}

// 证明"开关是不是真的生效"：看外挂自己有没有把设置写进 NSUserDefaults
static IMP o_setObj;
static void z_setObj(id self, SEL _cmd, id v, NSString *k) {
    if (k && ![k hasPrefix:@"NS"] && ![k hasPrefix:@"Apple"])
        QZAdd(@"[UD] %@ = %@", k, v);
    ((void (*)(id, SEL, id, NSString *))o_setObj)(self, _cmd, v, k);
}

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

// 只在自己那块矩形内接收触摸，其余位置放行给游戏
@interface QZHitView : UIView
@property (nonatomic) CGRect liveRect;
@end
@implementation QZHitView
- (BOOL)pointInside:(CGPoint)point withEvent:(UIEvent *)event {
    // 不用 CGRectContainsPoint，避免额外链接 CoreGraphics，手写判断
    CGRect r = self.liveRect;
    return point.x >= r.origin.x && point.x <= r.origin.x + r.size.width &&
           point.y >= r.origin.y && point.y <= r.origin.y + r.size.height;
}
@end

@interface QZBridge : NSObject
@end

@implementation QZBridge
- (void)onTap:(UITapGestureRecognizer *)g {
    CGPoint p = [g locationInView:gRoot];
    UIControl *c = QZControlAt(p);
    if (!c) {
        // 没点到 UIControl：看看是不是左侧标签栏（那 5 个是纯 UIView + 手势）
        NSArray *rail = nil;
        @try { rail = [gPopup valueForKey:@"railBtns"]; } @catch (NSException *e) {}
        for (UIView *b in rail) {
            CGRect r = [b convertRect:b.bounds toView:gRoot];
            if (p.x >= r.origin.x && p.x <= r.origin.x + r.size.width &&
                p.y >= r.origin.y && p.y <= r.origin.y + r.size.height) {
                @try {
                    [(id)gPopup performSelector:@selector(onTabTap:) withObject:b];
                    [(id)gPopup performSelector:@selector(rebuildPage)];
                } @catch (NSException *e) { QZAdd(@"[tab] 异常 %@", e); }
                QZAdd(@"[tab] 切到 %lu", (unsigned long)[rail indexOfObject:b]);
                return;
            }
        }
        QZAdd(@"[tap] 该位置无控件");
        return;
    }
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
        gPopup = popup;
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

        // 输入桥：新建一个 2600 层的高层窗口，只覆盖面板那块区域
        UIWindow *kw2 = QZKeyWin();
        QZHitView *hv = [[QZHitView alloc] initWithFrame:CGRectMake(0, 0, 1080, 810)];
        hv.liveRect = CGRectMake(20, 50, 1040, 720);
        hv.backgroundColor = [UIColor clearColor];
        hv.userInteractionEnabled = YES;
        gOverlay = hv;
        gBridge = [QZBridge new];
        UITapGestureRecognizer *tap = [[UITapGestureRecognizer alloc] initWithTarget:gBridge action:@selector(onTap:)];
        UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:gBridge action:@selector(onPan:)];
        [gOverlay addGestureRecognizer:tap];
        [gOverlay addGestureRecognizer:pan];
        static UIWindow *touchWin = nil;
        if (!touchWin) {
            touchWin = [[UIWindow alloc] initWithFrame:CGRectMake(0, 0, 1080, 810)];
            touchWin.windowLevel = 2600;          // 比面板(2100)和宏按钮(2200)都高
            touchWin.backgroundColor = [UIColor clearColor];
            if (@available(iOS 13.0, *)) {
                if (kw2) touchWin.windowScene = kw2.windowScene;   // 没这句窗口不显示
            }
            UIViewController *vc = [UIViewController new];
            vc.view = hv;
            touchWin.rootViewController = vc;
            touchWin.hidden = NO;
        } else {
            touchWin.rootViewController.view = hv;
            touchWin.hidden = NO;
        }
        QZAdd(@"触摸窗口 level=2600 scene=%@", touchWin.windowScene ? @"ok" : @"nil");

        [pv layoutIfNeeded];
        root.frame = pv.bounds;
        QZAdd(@"root frame=%@ subviews=%lu", NSStringFromCGRect(root.frame), (unsigned long)root.subviews.count);
        QZAdd(@"QZ71 面板已就绪：窗口=%@ 输入桥=%@",
              [popup isKindOfClass:[UIWindow class]] ? @"UIWindow" : @"UIView",
              gOverlay ? @"on" : @"off");
        QZAdd(@"点一下开关试试；拖动滑条也可以");
    }
}

__attribute__((constructor))
static void QZInit(void) {
    @autoreleasepool {
        QZAdd(@"QZ71 ctor");
        Class UD = [NSUserDefaults class];
        Method mSet = class_getInstanceMethod(UD, @selector(setObject:forKey:));
        if (mSet) { o_setObj = method_getImplementation(mSet);
                    method_setImplementation(mSet, (IMP)z_setObj); }
        Class AC0 = NSClassFromString(@"AuthCore");
        if (AC0) {
            @try {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Warc-performSelector-leaks"
                id did = [AC0 performSelector:@selector(deviceID)];
#pragma clang diagnostic pop
                QZAdd(@"[AUTH] deviceID=%@", did);
            } @catch (NSException *e) { QZAdd(@"[AUTH] deviceID 异常"); }
        }
        Class ac = NSClassFromString(@"AuthCore");
        if (ac) {
            Method m = class_getClassMethod(ac, @selector(isFeatureEnabled:));
            if (m) method_setImplementation(m, (IMP)z_isFeatureEnabled);
        }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{ QZRun(); });
    }
}
