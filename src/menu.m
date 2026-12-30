// AppKit only. All views and run selection belong to the main thread.
// Workers pass immutable CLI replies back to the main queue. The C service
// alone owns scheduling, evidence, authorization and export policy.
#import <AppKit/AppKit.h>
#import <QuartzCore/QuartzCore.h>
#include <libproc.h>
#include "ptm_handoff.h"
#include <sys/stat.h>
#include <unistd.h>

static NSColor *accent(void) {
    return [NSColor colorWithName:@"Plum Green" dynamicProvider:^NSColor *(NSAppearance *a) {
        BOOL dark = [[a bestMatchFromAppearancesWithNames:@[NSAppearanceNameDarkAqua, NSAppearanceNameAqua]]
                     isEqual:NSAppearanceNameDarkAqua];
        return dark ? [NSColor colorWithSRGBRed:.53 green:.82 blue:.72 alpha:1]
                    : [NSColor colorWithSRGBRed:.12 green:.39 blue:.31 alpha:1];
    }];
}

static NSString *path(NSString *folder, NSString *name) {
    return [folder stringByAppendingPathComponent:name];
}

static NSDictionary *object(NSData *data) {
    id value = data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL] : nil;
    return [value isKindOfClass:NSDictionary.class] ? value : nil;
}

static NSString *read_text(NSString *file) {
    return [NSString stringWithContentsOfFile:file encoding:NSUTF8StringEncoding error:NULL];
}

static BOOL owned_directory(NSString *dir) {
    struct stat info;
    return dir.isAbsolutePath && !lstat(dir.fileSystemRepresentation, &info) &&
           S_ISDIR(info.st_mode) && info.st_uid == getuid() && !(info.st_mode & 077);
}

static NSString *ui_identity(void) {
    struct proc_bsdinfo info = {0};
    if (proc_pidinfo(getpid(), PROC_PIDTBSDINFO, 0, &info, sizeof info) != sizeof info) return nil;
    return [NSString stringWithFormat:@"%d %llu\n", getpid(),
            (unsigned long long)info.pbi_start_tvsec * 1000000 + info.pbi_start_tvusec];
}

static BOOL fixture_only(NSDictionary *plan) {
    if (!([plan[@"adapter"] isEqual:@"fixture"] || [plan[@"adapter"] isEqual:@"replay"]) ||
        ![plan[@"steps"] isKindOfClass:NSArray.class] || ![plan[@"steps"] count]) return NO;
    for (NSDictionary *step in plan[@"steps"])
        if (![step isKindOfClass:NSDictionary.class] || ![step[@"image"] isEqual:@"fixture"]) return NO;
    return YES;
}

static NSString *compact_json(id obj) {
    if (![NSJSONSerialization isValidJSONObject:obj]) return @"—";
    NSData *data = [NSJSONSerialization dataWithJSONObject:obj options:0 error:NULL];
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
}

static NSString *time_label(NSDate *date) {
    static NSDateFormatter *fmt;
    if (!fmt) {
        fmt = [NSDateFormatter new];
        fmt.dateFormat = @"HH:mm:ss";
    }
    return date ? [fmt stringFromDate:date] : @"—";
}

// Limit work even for binary streams or output floods. Never modify the source.
static NSString *log_tail(NSString *file) {
    NSFileHandle *f = [NSFileHandle fileHandleForReadingAtPath:file];
    unsigned long long length;
    if (!f || ![f seekToEndReturningOffset:&length error:NULL]) return @"（不可读）";
    const NSUInteger limit = 4096;
    if (![f seekToOffset:length > limit ? length - limit : 0 error:NULL]) return @"（无法定位）";
    NSData *bytes = [f readDataUpToLength:limit error:NULL];
    [f closeAndReturnError:NULL];
    if (!length) return @"（空）";
    if (!bytes.length) return @"（读取失败）";
    NSString *s = [[NSString alloc] initWithData:bytes encoding:NSUTF8StringEncoding];
    if (!s || memchr(bytes.bytes, 0, bytes.length)) {
        NSMutableString *hex = [@"二进制，末尾最多 64 字节\n" mutableCopy];
        const unsigned char *p = bytes.bytes;
        for (NSUInteger i = bytes.length > 64 ? bytes.length - 64 : 0; i < bytes.length; i++)
            [hex appendFormat:@"%02x ", p[i]];
        return hex;
    }
    return length > limit ? [@"… " stringByAppendingString:s] : s;
}

typedef void (^reply_block)(BOOL ok, NSString *text);

// No PATH lookup or shell. Drain both descriptors on the worker, never the UI.
static void call_ptm(NSArray<NSString *> *args, reply_block reply) {
    NSURL *cli = [[NSBundle.mainBundle.executableURL URLByDeletingLastPathComponent]
                  URLByAppendingPathComponent:@"ptm"];
    // Serialize visibility events and service changes. Exports and operator
    // controls keep independent workers so a slow file never delays a stop.
    static dispatch_queue_t lifecycle;
    if (!lifecycle) lifecycle = dispatch_queue_create("ptm.menu.lifecycle", DISPATCH_QUEUE_SERIAL);
    BOOL ordered = [@[@"resume", @"shutdown"] containsObject:args[0]] ||
        ([args[0] isEqual:@"command"] && [@[@"open", @"close"] containsObject:args[2]]);
    dispatch_async(ordered ? lifecycle : dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            NSTask *task = [NSTask new];
            task.executableURL = cli;
            task.arguments = args;
            task.standardInput = NSFileHandle.fileHandleWithNullDevice;
            NSPipe *pipe = [NSPipe pipe];
            task.standardOutput = pipe;
            task.standardError = pipe;
            NSError *error = nil;
            BOOL ok = [task launchAndReturnError:&error];
            NSString *message = nil;
            if (ok) {
                NSData *data = [pipe.fileHandleForReading readDataToEndOfFileAndReturnError:&error];
                [task waitUntilExit];
                ok = !error && task.terminationReason == NSTaskTerminationReasonExit && task.terminationStatus == 0;
                message = [[[NSString alloc] initWithData:data ?: [NSData data] encoding:NSUTF8StringEncoding]
                           stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
            }
            NSString *text = message.length ? message : error.localizedDescription ?: (ok ? @"已提交" : @"后台命令失败");
            if (reply) dispatch_async(dispatch_get_main_queue(), ^{ reply(ok, text); });
        }
    });
}

@interface PTMView : NSView
@end
@implementation PTMView
- (BOOL)isFlipped { return YES; }
@end

@interface PTMProgress : NSProgressIndicator
@end
@implementation PTMProgress
- (void)drawRect:(NSRect)rect {
    NSRect bar = self.bounds;
    [NSColor.quaternaryLabelColor setFill];
    [[NSBezierPath bezierPathWithRoundedRect:bar xRadius:4 yRadius:4] fill];
    bar.size.width *= MAX(0, MIN(self.doubleValue, 1));
    if (bar.size.width > 0) {
        [accent() setFill];
        [[NSBezierPath bezierPathWithRoundedRect:bar xRadius:4 yRadius:4] fill];
    }
    (void)rect;
}
@end

@interface PTMPanel : NSPanel
@end
@implementation PTMPanel
- (BOOL)canBecomeKeyWindow { return YES; }
- (void)cancelOperation:(id)sender { [NSApp.delegate performSelector:@selector(toggle:) withObject:sender]; }
@end

enum { PLAN, HISTORY, RESOURCES, EXPORT };
static const CGFloat WIDTH = 640, HEIGHT = 602, INSET = 22, INNER = 596;

static NSTextField *label(NSView *host, CGFloat x, CGFloat y, CGFloat w, CGFloat size, NSString *s) {
    NSTextField *field = [NSTextField labelWithString:s];
    field.font = [NSFont systemFontOfSize:size];
    field.frame = NSMakeRect(x, y, w, ceil(size) + 7);
    field.lineBreakMode = NSLineBreakByTruncatingTail;
    field.maximumNumberOfLines = 1;
    [host addSubview:field];
    return field;
}

static NSButton *button(NSView *host, CGFloat x, CGFloat y, CGFloat w, NSString *title, SEL action) {
    NSButton *b = [NSButton buttonWithTitle:title target:NSApp.delegate action:action];
    b.frame = NSMakeRect(x, y, w, 30);
    [host addSubview:b];
    return b;
}

static NSTextView *text_box(NSView *host, NSRect frame, NSString *name) {
    NSScrollView *scroll = [[NSScrollView alloc] initWithFrame:frame];
    scroll.hasVerticalScroller = YES;
    scroll.autohidesScrollers = YES;
    scroll.borderType = NSNoBorder;
    scroll.wantsLayer = YES;
    scroll.layer.cornerRadius = 9;
    scroll.layer.masksToBounds = YES;
    NSTextView *view = [[NSTextView alloc] initWithFrame:scroll.contentView.bounds];
    view.textContainerInset = NSMakeSize(9, 9);
    view.autoresizingMask = NSViewWidthSizable;
    view.textContainer.widthTracksTextView = YES;
    view.font = [NSFont monospacedSystemFontOfSize:12.5 weight:NSFontWeightRegular];
    view.backgroundColor = [NSColor colorWithName:@"Transcript" dynamicProvider:^NSColor *(NSAppearance *appearance) {
        (void)appearance;
        return [NSColor.textBackgroundColor blendedColorWithFraction:.045 ofColor:NSColor.labelColor];
    }];
    scroll.backgroundColor = view.backgroundColor;
    view.editable = NO;
    view.richText = NO;
    view.accessibilityLabel = name;
    scroll.documentView = view;
    [host addSubview:scroll];
    return view;
}

static void show_text(NSTextView *view, NSString *text) {
    if (![view.string isEqual:text]) {
        view.string = text ?: @"";
        [view scrollRangeToVisible:NSMakeRange(0, 0)];
    }
}

static NSPopUpButton *choice(NSView *host, CGFloat x, CGFloat y, CGFloat w, NSString *name, NSArray *titles, SEL action) {
    NSPopUpButton *menu = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(x, y, w, 30) pullsDown:NO];
    menu.accessibilityLabel = name;
    [menu addItemsWithTitles:titles];
    menu.target = NSApp.delegate;
    menu.action = action;
    [host addSubview:menu];
    return menu;
}

static NSDatePicker *timestamp_picker(NSView *host, CGFloat x, CGFloat y, NSInteger offset, SEL action) {
    NSDatePicker *p = [[NSDatePicker alloc] initWithFrame:NSMakeRect(x, y, 223, 28)];
    p.datePickerStyle = NSDatePickerStyleTextFieldAndStepper;
    p.datePickerElements = NSDatePickerElementFlagYearMonthDay | NSDatePickerElementFlagHourMinuteSecond;
    p.locale = [NSLocale localeWithLocaleIdentifier:@"zh_CN"];
    p.dateValue = [NSDate dateWithTimeIntervalSinceNow:offset];
    p.accessibilityLabel = offset ? @"起始时间" : @"结束时间";
    p.target = NSApp.delegate;
    p.action = action;
    [host addSubview:p];
    return p;
}

@interface PTMMenu : NSObject <NSApplicationDelegate, NSWindowDelegate> {
    NSStatusItem *item;
    PTMPanel *panel;
    NSTextField *title, *state, *summary, *age, *focus, *notice;
    NSProgressIndicator *progress;
    NSSegmentedControl *tabs;
    NSArray<NSView *> *pages;
    NSButton *evidence, *start, *load, *example, *pause, *end, *stop, *retry, *revise, *save;
    NSTextView *preview, *left, *right, *metrics, *export_log;
    NSTextField *plan_title, *chain, *impact, *range_label, *previous_title, *current_title;
    NSSearchField *search;
    NSButton *filter_time;
    NSPopUpButton *attempts, *scope, *format, *processes, *services;
    NSDatePicker *since, *until, *from, *to;
    NSString *home, *run, *candidate, *sample, *test_run, *test_out, *previous_run;
    NSData *candidate_bytes;
    NSDictionary *snapshot;
    NSArray<NSDictionary *> *filtered;
    NSTimer *ticker;
    dispatch_source_t termination;
    NSDate *last_status;
    BOOL testing, reconnecting, panel_mode, previewing, launching, saving, command_busy;
    BOOL observing, stale, isolated, quitting, panel_started, panel_closed;
    dispatch_group_t visibility;
    NSUInteger test_phase;
    NSTimeInterval test_deadline;
    int exit_status;
}
- (void)toggle:(id)sender;
- (int)exit_status;
@end

@implementation PTMMenu

- (void)build {
    panel = [[PTMPanel alloc] initWithContentRect:NSMakeRect(0, 0, WIDTH, HEIGHT)
                                      styleMask:NSWindowStyleMaskNonactivatingPanel
                                        backing:NSBackingStoreBuffered defer:NO];
    panel.title = @"梅花试验监测器";
    panel.delegate = self;
    panel.level = NSFloatingWindowLevel;
    panel.hidesOnDeactivate = NO;
    panel.releasedWhenClosed = NO;
    panel.backgroundColor = NSColor.clearColor;
    panel.opaque = NO;
    panel.hasShadow = YES;
    panel.movableByWindowBackground = YES;
    PTMView *root = [[PTMView alloc] initWithFrame:NSMakeRect(0, 0, WIDTH, HEIGHT)];
    panel.contentView = root;
    root.wantsLayer = YES;
    root.layer.cornerRadius = 15;
    root.layer.masksToBounds = YES;
    NSBox *base = [[NSBox alloc] initWithFrame:root.bounds];
    base.boxType = NSBoxCustom;
    base.borderWidth = 0;
    base.fillColor = NSColor.windowBackgroundColor;
    [root addSubview:base];
    NSImageView *pulse = [NSImageView imageViewWithImage:[NSImage imageWithSystemSymbolName:@"waveform.path.ecg"
                                                                    accessibilityDescription:@"试验监测"]];
    pulse.frame = NSMakeRect(INSET, 15, 26, 26);
    pulse.contentTintColor = accent();
    [root addSubview:pulse];
    title = label(root, 56, 15, 388, 19, @"梅花试验监测器");
    title.font = [NSFont systemFontOfSize:19 weight:NSFontWeightSemibold];
    state = label(root, 443, 19, 131, 14, @"未载入");
    state.alignment = NSTextAlignmentRight;
    state.font = [NSFont systemFontOfSize:14 weight:NSFontWeightMedium];
    NSButton *close = button(root, 586, 13, 32, @"", @selector(toggle:));
    close.image = [NSImage imageWithSystemSymbolName:@"xmark.circle.fill" accessibilityDescription:@"收起面板"];
    close.bordered = NO;
    close.toolTip = @"收起面板 (Esc)";
    close.keyEquivalent = @"\033";
    close.keyEquivalentModifierMask = 0;
    summary = label(root, INSET, 51, 382, 13, @"");
    age = label(root, 404, 51, 214, 12, @"");
    age.alignment = NSTextAlignmentRight;
    progress = [[PTMProgress alloc] initWithFrame:NSMakeRect(INSET, 76, INNER, 7)];
    progress.style = NSProgressIndicatorStyleBar;
    progress.indeterminate = NO;
    progress.maxValue = 1;
    [root addSubview:progress];
    focus = label(root, INSET, 98, 433, 13, @"");
    evidence = button(root, 464, 90, 158, @"查看三次证据", @selector(show_evidence:));
    tabs = [NSSegmentedControl segmentedControlWithLabels:@[@"试验计划", @"进程与裁决", @"系统资源", @"导出"]
                                           trackingMode:NSSegmentSwitchTrackingSelectOne
                                                 target:self action:@selector(change_page:)];
    tabs.frame = NSMakeRect(INSET, 128, INNER, 30);
    tabs.selectedSegment = PLAN;
    [root addSubview:tabs];
    NSMutableArray *all = [NSMutableArray new];
    for (NSInteger i = 0; i < 4; i++) {
        NSView *v = [[PTMView alloc] initWithFrame:NSMakeRect(INSET, 173, INNER, 330)];
        [root addSubview:v];
        [all addObject:v];
        v.hidden = (i != PLAN);
    }
    pages = all.copy;
    NSView *p = pages[PLAN];
    load = button(p, -4, 0, 116, @"载入计划…", @selector(load_plan:));
    load.keyEquivalent = @"o";
    example = button(p, 114, 0, 112, @"载入示例", @selector(load_plan:));
    plan_title = label(p, 240, 6, 219, 13, @"");
    start = button(p, 460, 0, 140, @"启动新试验", @selector(start_plan:));
    start.bezelColor = [NSColor colorWithSRGBRed:.17 green:.43 blue:.34 alpha:1];
    start.enabled = NO;
    preview = text_box(p, NSMakeRect(0, 40, INNER, 290), @"计划预览");
    p = pages[HISTORY];
    search = [[NSSearchField alloc] initWithFrame:NSMakeRect(0, 1, 236, 27)];
    search.placeholderString = @"点位、进程号、结果或原因";
    search.accessibilityLabel = search.placeholderString;
    search.target = self;
    search.action = @selector(filter:);
    search.sendsSearchStringImmediately = YES;
    [p addSubview:search];
    attempts = choice(p, 244, 0, 355, @"尝试记录", @[], @selector(detail:));
    filter_time = [NSButton checkboxWithTitle:@"限制时段" target:self action:@selector(filter:)];
    filter_time.frame = NSMakeRect(0, 37, 105, 25);
    [p addSubview:filter_time];
    since = timestamp_picker(p, 114, 35, -300, @selector(filter:));
    label(p, 344, 40, 24, 13, @"至");
    until = timestamp_picker(p, 371, 35, 0, @selector(filter:));
    chain = label(p, 0, 72, INNER, 13, @"");
    chain.textColor = accent();
    impact = label(p, 0, 94, INNER, 12, @"");
    previous_title = label(p, 0, 118, 292, 12, @"上一次");
    current_title = label(p, 304, 118, 292, 12, @"所选尝试");
    left = text_box(p, NSMakeRect(0, 139, 292, 150), @"上一次尝试输出");
    right = text_box(p, NSMakeRect(304, 139, 292, 150), @"所选尝试输出");
    retry = button(p, -4, 301, 115, @"再试一次…", @selector(decide:));
    revise = button(p, 115, 301, 168, @"调整后另开版本…", @selector(decide:));
    button(p, 449, 301, 151, @"显示原件目录", @selector(reveal:));
    metrics = text_box(pages[RESOURCES], NSMakeRect(0, 0, INNER, 330), @"最近的完整采样");
    metrics.font = [NSFont monospacedSystemFontOfSize:13 weight:NSFontWeightRegular];
    p = pages[EXPORT];
    label(p, 0, 6, 78, 13, @"导出范围");
    scope = choice(p, 89, 0, 178, @"导出范围", @[@"整场", @"指定进程", @"最近五分钟", @"指定时段"], @selector(export_options:));
    processes = choice(p, 273, 0, 327, @"导出的尝试", @[], @selector(export_options:));
    from = timestamp_picker(p, 92, 39, -300, @selector(export_options:));
    label(p, 326, 44, 24, 13, @"至");
    to = timestamp_picker(p, 354, 39, 0, @selector(export_options:));
    label(p, 0, 44, 86, 13, @"本地时间");
    label(p, 0, 84, 78, 13, @"文件格式");
    format = choice(p, 89, 78, 264, @"导出格式", @[@"脱敏证据包 ZIP", @"文本日志", @"CSV 表格", @"私有原件（仅限本机）"], @selector(export_options:));
    save = button(p, 435, 78, 165, @"另存为…", @selector(export_now:));
    range_label = label(p, 0, 121, INNER, 13, @"");
    export_log = text_box(p, NSMakeRect(0, 151, INNER, 179), @"导出结果");
    NSBox *line = [[NSBox alloc] initWithFrame:NSMakeRect(INSET, 513, INNER, 1)];
    line.boxType = NSBoxSeparator;
    [root addSubview:line];
    notice = label(root, INSET, 522, INNER, 12.5, @"");
    notice.selectable = YES;
    pause = button(root, 18, 552, 89, @"暂停", @selector(decide:));
    end = button(root, 110, 552, 111, @"结束此项…", @selector(decide:));
    stop = button(root, 224, 552, 121, @"整场停线…", @selector(decide:));
    services = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(377, 552, 113, 30) pullsDown:YES];
    [services addItemsWithTitles:@[@"后台", @"重新连接", @"关闭后台…", @"打开试验目录…",@"重试待决组件…"]];
    services.target = self;
    services.action = @selector(service:);
    [root addSubview:services];
    NSButton *quit = button(root, 497, 552, 125, @"退出界面", @selector(quit:));
    quit.keyEquivalent = @"q";
    quit.toolTip = @"保留运行中的试验";
}

- (void)notify:(NSString *)text error:(BOOL)bad {
    notice.stringValue = [text componentsSeparatedByString:@"\n"].firstObject ?: @"";
    notice.toolTip = text;
    notice.textColor = bad ? NSColor.systemRedColor : NSColor.secondaryLabelColor;
    if (testing || reconnecting) {
        fprintf(stderr, "%s %s\n", bad ? "ERROR" : "UI", text.UTF8String);
        if (bad) exit_status = 1;
    }
}

- (NSString *)describe:(NSDictionary *)plan frozen:(BOOL)frozen {
    if (!plan) return @"尚未载入计划。\n\n选择 JSON 文件，或载入内置示例预览。";
    NSMutableString *s = [NSMutableString stringWithFormat:@"%@   v%@   %@   %@ 项   %@\n",
                          plan[@"name"], plan[@"version"], plan[@"adapter"],
                          @([plan[@"steps"] count]), frozen ? @"本场已冻结" : @"待启动"];
    NSInteger n = 0;
    for (NSDictionary *step in plan[@"steps"]) {
        if (![step isKindOfClass:NSDictionary.class]) return @"计划内容不完整";
        [s appendFormat:@"\n%02ld  %@    期限 %@ ms    恢复 %@\n"
                         "镜像 %@    参数 %@    目录 %@\n"
                         "输入 %@    依赖 %@    互斥 %@    成功 %@\n",
         (long)++n, step[@"id"], step[@"timeout_ms"], step[@"unit"], step[@"image"],
         compact_json(step[@"args"]), step[@"cwd"], step[@"input"],
         compact_json(step[@"depends"]), step[@"resource"], step[@"success"]];
        if (step[@"after_attempts"]) [s appendFormat:@"顺序条件 %@\n", compact_json(step[@"after_attempts"])];
        if (step[@"stall_ms"]) [s appendFormat:@"无进展时限 %@ ms\n", step[@"stall_ms"]];
        if (step[@"sha256"]) [s appendFormat:@"SHA-256 %@\n", step[@"sha256"]];
    }
    if (plan[@"profile"]) [s appendFormat:@"\n配置\n%@", compact_json(plan[@"profile"])];
    return s;
}

- (NSDictionary *)step:(NSString *)point {
    for (NSDictionary *d in snapshot[@"steps"]) if ([d[@"id"] isEqual:point]) return d;
    return nil;
}

- (NSDictionary *)pending {
    for (NSDictionary *d in snapshot[@"steps"]) if ([d[@"state"] isEqual:@"待决"]) return d;
    return nil;
}

- (NSDictionary *)selected {
    NSInteger i = attempts.indexOfSelectedItem;
    return i >= 0 && (NSUInteger)i < filtered.count ? filtered[i] : nil;
}

- (NSString *)details:(NSDictionary *)a {
    if (!a) return @"没有前一次尝试";
    NSString *dir = path(path(run, @"attempts"), [a[@"id"] stringValue]);
    NSString *start_time = [a[@"started"] doubleValue] > 0 ?
        time_label([NSDate dateWithTimeIntervalSince1970:[a[@"started"] doubleValue]]) : @"未知";
    NSString *duration = [a[@"ended"] doubleValue] > 0 && [a[@"pid"] intValue] > 0 ?
        [NSString stringWithFormat:@"%.1f ms", [a[@"elapsed_ms"] doubleValue]] : @"—";
    return [NSString stringWithFormat:@"%@  %@  PID %@\n%@  %@\n输入 %@\n错误输出  %@\n标准输出\n%@",
            start_time, duration, a[@"pid"] ?: @"—", a[@"result"],
            a[@"reason"] ?: @"", a[@"input"] ?: @"—", log_tail(path(dir, @"stderr.log")),
            log_tail(path(dir, @"stdout.log"))];
}

- (void)detail:(id)sender {
    NSDictionary *a = [self selected], *d = [self step:a[@"point"]], *prev = nil;
    BOOL waiting = [d[@"state"] isEqual:@"待决"] && !stale;
    BOOL active = !isolated && !stale && !command_busy && ![snapshot[@"state"] isEqual:@"已停线"];
    retry.enabled = revise.enabled = waiting && active;
    end.enabled = d && active &&
        ![@[@"已完成", @"已结束", @"功能失败"] containsObject:d[@"state"]];
    if (!a) {
        chain.stringValue = @"没有匹配的尝试";
        impact.stringValue = @"";
        previous_title.stringValue = @"上一次";
        current_title.stringValue = @"所选尝试";
        show_text(left, @"");
        show_text(right, @"");
        return;
    }
    NSMutableArray *history = [NSMutableArray new], *blocked = [NSMutableArray new], *others = [NSMutableArray new];
    double total_ms = 0;
    for (NSDictionary *row in snapshot[@"attempts"]) {
        if (![row[@"point"] isEqual:a[@"point"]]) continue;
        if ([row[@"id"] isEqual:a[@"previous"]]) prev = row;
        [history addObject:[NSString stringWithFormat:@"#%@ %@", row[@"id"], [row[@"reason"] length] ? row[@"reason"] : row[@"result"]]];
        if ([row[@"previous"] integerValue] > 0) total_ms += [row[@"elapsed_ms"] doubleValue];
    }
    for (NSDictionary *other in snapshot[@"steps"]) {
        if ([other[@"id"] isEqual:a[@"point"]]) continue;
        NSString *text = [NSString stringWithFormat:@"%@ %@", other[@"id"], other[@"state"]];
        if ([other[@"depends"] containsObject:a[@"point"]]) [blocked addObject:text];
        else [others addObject:text];
    }
    chain.stringValue = [NSString stringWithFormat:@"%@ · %@%@   %@", a[@"point"], d[@"state"],
                         waiting ? [NSString stringWithFormat:@" v%@", d[@"version"]] : @"",
                         [history componentsJoinedByString:@" → "]];
    chain.toolTip = chain.stringValue;
    impact.stringValue = [NSString stringWithFormat:@"重试执行 %.0f ms    直接依赖 %@    其他 %@",
                          total_ms, blocked.count ? [blocked componentsJoinedByString:@"、"] : @"无",
                          others.count ? [others componentsJoinedByString:@"、"] : @"无"];
    impact.toolTip = impact.stringValue;
    previous_title.stringValue = prev ? [NSString stringWithFormat:@"前一次  #%@ · %@", prev[@"id"], prev[@"result"]] : @"前一次";
    current_title.stringValue = [NSString stringWithFormat:@"所选尝试  #%@ · %@", a[@"id"], a[@"result"]];
    show_text(left, [self details:prev]);
    show_text(right, [self details:a]);
    if (a[@"id"]) [processes selectItemWithTag:[a[@"id"] integerValue]];
    [self export_options:nil];
    (void)sender;
}

- (void)filter:(id)sender {
    BOOL limited = filter_time.state == NSControlStateValueOn;
    since.enabled = until.enabled = limited;
    NSNumber *selected = [self selected][@"id"];
    NSString *query = search.stringValue;
    NSMutableArray *rows = [NSMutableArray new];
    [attempts removeAllItems];
    NSInteger index = -1;
    for (NSDictionary *a in [snapshot[@"attempts"] reverseObjectEnumerator]) {
        NSString *text = [NSString stringWithFormat:@"#%@   %@    PID %@    %@   %@", a[@"id"], a[@"point"],
                          a[@"pid"], a[@"result"], a[@"reason"] ?: @""];
        if (query.length && ![text localizedCaseInsensitiveContainsString:query]) continue;
        double timestamp = [a[@"started"] doubleValue];
        if (limited && (timestamp < floor(since.dateValue.timeIntervalSince1970) ||
                        timestamp > floor(until.dateValue.timeIntervalSince1970))) continue;
        if ([selected isEqual:a[@"id"]]) index = rows.count;
        [rows addObject:a];
        [attempts addItemWithTitle:text];
    }
    filtered = rows.copy;
    if (index >= 0) [attempts selectItemAtIndex:index];
    attempts.enabled = filtered.count > 0;
    [self detail:sender];
}

- (void)show_evidence:(id)sender {
    NSDictionary *point = [self pending];
    filter_time.state = NSControlStateValueOff;
    search.stringValue = point[@"id"] ?: @"";
    tabs.selectedSegment = HISTORY;
    [self change_page:sender];
    if (point) {
        for (NSUInteger i = 0; i < filtered.count; i++) {
            if ([filtered[i][@"point"] isEqual:point[@"id"]]) {
                [attempts selectItemAtIndex:i];
                [self detail:nil];
                break;
            }
        }
    }
}

- (void)change_page:(id)sender {
    NSInteger page = tabs.selectedSegment;
    for (NSInteger i = 0; i < (NSInteger)pages.count; i++) pages[i].hidden = i != page;
    if (page == HISTORY) [self filter:nil];
    if (page == EXPORT) [self export_options:nil];
    [self refresh:nil];
    (void)sender;
}

- (void)refresh:(id)sender {
    NSFileManager *files = NSFileManager.defaultManager;
    NSString *status_file = path(run, @"status.json");
    NSDate *mtime = status_file ? [files attributesOfItemAtPath:status_file error:NULL].fileModificationDate : nil;
    BOOL changed = !snapshot || ![mtime isEqual:last_status];
    if (mtime && changed) {
        NSDictionary *next = object([NSData dataWithContentsOfFile:status_file]);
        if ([next[@"attempts"] isKindOfClass:NSArray.class] && [next[@"steps"] isKindOfClass:NSArray.class] &&
            [next[@"name"] isKindOfClass:NSString.class] && [next[@"run_id"] isEqual:read_text(path(run, @"run.id"))]) {
            snapshot = next;
            last_status = mtime;
        } else mtime = nil;
    }
    stale = run && (!mtime || ![files fileExistsAtPath:path(run, @"pids.txt")]);
    BOOL waiting = [snapshot[@"pending"] integerValue] > 0;
    NSString *status = snapshot[@"state"] ?: (run ? @"等待快照" : (candidate ? @"待启动" : @"未载入"));
    if (stale && snapshot) status = mtime ? @"离线记录" : @"快照不可用";
    NSString *brief = snapshot ? [NSString stringWithFormat:@"%@%@/%@", waiting ? @"待决 " : @"", snapshot[@"completed"], snapshot[@"total"]] : @"试验";
    if (stale) brief = @"断开";
    if (![item.button.title isEqual:brief]) item.button.title = brief;
    item.button.toolTip = [NSString stringWithFormat:@"梅花试验监测器 · %@", status];
    if (!panel.isVisible) return;
    title.stringValue = snapshot[@"name"] ?: object(candidate_bytes)[@"name"] ?: @"梅花试验监测器";
    title.toolTip = snapshot[@"run_id"] ?: title.stringValue;
    state.stringValue = status;
    state.textColor = waiting || stale ? NSColor.systemOrangeColor : accent();
    NSSet *tried = [NSSet setWithArray:[snapshot[@"attempts"] valueForKey:@"point"] ?: @[]];
    NSInteger untried = MAX(0, [snapshot[@"total"] integerValue] - (NSInteger)tried.count);
    summary.stringValue = snapshot ?
        [NSString stringWithFormat:@"完成 %@ / %@   待决 %@   未尝试 %ld   失败 %@   重启 %@",
         snapshot[@"completed"], snapshot[@"total"], snapshot[@"pending"], (long)untried,
         snapshot[@"failures"], snapshot[@"restarts"]] : @"暂无试验进度";
    progress.doubleValue = [snapshot[@"completed"] doubleValue] / MAX(1.0, [snapshot[@"total"] doubleValue]);
    NSDictionary *pending = [self pending];
    if (pending) {
        NSString *also = [snapshot[@"current"] length] && ![pending[@"id"] isEqual:snapshot[@"current"]] ?
            [NSString stringWithFormat:@"    正在执行 %@", snapshot[@"current"]] : @"";
        focus.stringValue = [NSString stringWithFormat:@"%@ · %@ 次中断，等待人工决定%@", pending[@"id"], pending[@"count"], also];
    } else if (snapshot) {
        focus.stringValue = [snapshot[@"current"] length] ?
            [NSString stringWithFormat:@"当前点位    %@", snapshot[@"current"]] : @"当前没有在途点位";
    } else focus.stringValue = candidate ? @"计划已校验，尚未启动" : @"载入后可查看启动条件和步骤顺序";
    NSDictionary *roleInfo=object([NSData dataWithContentsOfFile:path(run,@"roles.json")]);
    NSArray *roles=roleInfo[@"pending"];
    if(roles.count) {
        NSDictionary *r=roles.firstObject;
        focus.stringValue=[NSString stringWithFormat:@"组件 %@ 已退出 %@ 次，等待决定",r[@"role"],r[@"failures"]];
    } else if(!pending && [snapshot[@"state"] isEqual:@"受阻"]){
        for(NSDictionary *d in snapshot[@"steps"])if([d[@"block"] length]){
          focus.stringValue=[NSString stringWithFormat:@"受阻 %@ 项 · %@ · %@",snapshot[@"blocked"],d[@"id"],d[@"block"]]; break;
        }
    } else if(!pending&&[snapshot[@"watch"] length]&&![snapshot[@"current"] length]){
        focus.stringValue=[NSString stringWithFormat:@"%@ · %@",status,snapshot[@"watch"]];
    }
    focus.toolTip = focus.stringValue;
    evidence.title = waiting ? @"查看三次证据" : @"查看进程记录";
    evidence.enabled = tried.count > 0;
    BOOL active = !isolated && !stale && snapshot && ![@[@"已停线", @"已完成"] containsObject:status];
    pause.title = [@[@"已暂停", @"保护中"] containsObject:status] ? @"继续" : @"暂停";
    pause.enabled = stop.enabled = active && !command_busy;
    if (changed || !sender) {
        if(snapshot && !candidate && [snapshot[@"blocked"] integerValue]>0){
            NSMutableString *pendingSteps=[NSMutableString stringWithString:@"尚未满足的条件\n"];
            for(NSDictionary *d in snapshot[@"steps"]){
                if([d[@"block"] length])[pendingSteps appendFormat:@"%@    %@\n",d[@"id"],d[@"block"]];
            }
            NSDictionary *plan=object([NSData dataWithContentsOfFile:path(run,@"plan.json")]);
            [pendingSteps appendFormat:@"\n%@",[self describe:plan frozen:YES]];
            show_text(preview,pendingSteps);
        }
        NSInteger tag = processes.selectedTag;
        [processes removeAllItems];
        for (NSDictionary *a in [snapshot[@"attempts"] reverseObjectEnumerator]) {
            [processes addItemWithTitle:[NSString stringWithFormat:@"#%@   %@   PID %@", a[@"id"], a[@"point"], a[@"pid"]]];
            processes.lastItem.tag = [a[@"id"] integerValue];
        }
        if (tag > 0) [processes selectItemWithTag:tag];
        if (tabs.selectedSegment == HISTORY) [self filter:nil];
        else {
            [self export_options:nil];
            end.enabled = active && ([snapshot[@"current"] length] || pending) && !command_busy;
        }
    }
    NSString *m = path(run, @"metrics.txt");
    NSDate *sample_time = m ? [files attributesOfItemAtPath:m error:NULL].fileModificationDate : nil;
    double seconds = -sample_time.timeIntervalSinceNow;
    age.stringValue = sample_time ? [NSString stringWithFormat:@"%@ %@ · %.0f 秒前",
                                     seconds > 2 ? @"过期" : @"采样", time_label(sample_time), MAX(0, seconds)] : @"采样尚不可用";
    age.textColor = sample_time && seconds > 2 ? NSColor.systemOrangeColor : NSColor.secondaryLabelColor;
    if (tabs.selectedSegment == RESOURCES) show_text(metrics, m ? read_text(m) ?: @"暂无完整采样" : @"暂无完整采样");
}

- (void)mark:(BOOL)opened {
    if (!run || observing == opened ||
        ![NSFileManager.defaultManager fileExistsAtPath:path(run, @"pids.txt")]) return;
    observing = opened;
    dispatch_group_enter(visibility);
    call_ptm(@[@"command", run, opened ? @"open" : @"close", @"-", @"0"], ^(BOOL ok, NSString *text) {
        if (!ok) [self notify:[@"面板事件未登记 · " stringByAppendingString:text] error:YES];
        dispatch_group_leave(self->visibility);
    });
}

- (void)record_close:(NSString *)reason {
    if (!panel_started || panel_closed) return;
    panel_closed = YES;
    NSString *record = [NSString stringWithFormat:@"%d %.6f %@\n", getpid(),
                        NSDate.date.timeIntervalSince1970, reason];
    if (![record writeToFile:path(run, @"panel-close.txt") atomically:YES encoding:NSUTF8StringEncoding error:NULL]) {
        fprintf(stderr, "panel-close write failed\n");
        exit_status = 1;
    }
}

- (void)hide {
    [self record_close:@"hidden"];
    [panel orderOut:nil];
    [self mark:NO];
    [ticker invalidate];
    ticker = nil;
    if (run) ticker = [NSTimer scheduledTimerWithTimeInterval:3 target:self selector:@selector(refresh:) userInfo:nil repeats:YES];
}

- (void)toggle:(id)sender {
    if (panel.isVisible) { [self hide]; return; }
    if (launching) return;
    NSRect anchor = [item.button.window convertRectToScreen:[item.button convertRect:item.button.bounds toView:nil]];
    NSScreen *screen = item.button.window.screen ?: NSScreen.mainScreen;
    NSRect visible = screen.visibleFrame;
    CGFloat x = MAX(NSMinX(visible)+4, MIN(NSMaxX(visible)-WIDTH-4, NSMidX(anchor)-WIDTH/2));
    [panel setFrameTopLeftPoint:NSMakePoint(x, NSMaxY(visible)-4)];
    [panel orderFront:nil];
    if (ptm_panel_may_key(launching,panel_mode,testing,reconnecting)) [panel makeKeyWindow];
    [self mark:YES];
    [self refresh:nil];
    [ticker invalidate];
    ticker = [NSTimer scheduledTimerWithTimeInterval:1 target:self selector:@selector(refresh:) userInfo:nil repeats:YES];
    (void)sender;
}

- (void)withdraw {
    [self mark:NO];
    NSString *pid_file = path(run, @"ui.pid");
    if (pid_file && [read_text(pid_file) isEqual:ui_identity()]) {
        NSError *error;
        if (![NSFileManager.defaultManager removeItemAtPath:pid_file error:&error])
            fprintf(stderr, "ui.pid: %s\n", error.localizedDescription.UTF8String);
    }
}

- (void)attach:(NSString *)directory {
    if (directory && !owned_directory(directory)) {
        [self notify:@"请选择当前用户独享的试验目录" error:YES];
        return;
    }
    [self withdraw];
    run = directory;
    snapshot = nil;
    last_status = nil;
    candidate = nil;
    candidate_bytes = nil;
    previous_run = nil;
    start.enabled = NO;
    search.stringValue = @"";
    filter_time.state = NSControlStateValueOff;
    filtered = nil;
    [attempts removeAllItems];
    [processes removeAllItems];
    plan_title.stringValue = run ? @"本场计划" : @"";
    NSDictionary *plan = run ? object([NSData dataWithContentsOfFile:path(run, @"plan.json")]) : nil;
    show_text(preview, [self describe:plan frozen:YES]);
    show_text(export_log, @"");
    if (run) {
        NSError *err = nil;
        NSString *pid = ui_identity();
        if (![pid writeToFile:path(run, @"ui.pid") atomically:YES encoding:NSUTF8StringEncoding error:&err])
            [self notify:err.localizedDescription ?: @"无法核对界面实例" error:YES];
        if (panel.isVisible) [self mark:YES];
    }
    [self refresh:nil];
    if (run && panel.isVisible && !testing && !reconnecting && !panel_mode) {
        if (![run.stringByDeletingLastPathComponent isEqual:home]) return;
        NSError *err;
        if (![run.lastPathComponent writeToFile:path(home, @"latest") atomically:YES encoding:NSUTF8StringEncoding error:&err])
            [self notify:err.localizedDescription error:YES];
    }
}

- (void)validate_plan:(NSString *)file {
    if (launching || previewing || !file) return;
    start.enabled = load.enabled = example.enabled = NO;
    previewing = YES;
    candidate = nil;
    candidate_bytes = nil;
    plan_title.stringValue = @"校验中";
    [self notify:@"正在核对计划和镜像…" error:NO];
    struct stat st;
    if (lstat(file.fileSystemRepresentation, &st) || !S_ISREG(st.st_mode) || st.st_size > 1024*1024) {
        previewing = NO;
        load.enabled = example.enabled = !isolated;
        plan_title.stringValue = @"无法载入";
        [self notify:@"请选择不超过 1 MiB 的 JSON 文件，不能使用符号链接" error:YES];
        return;
    }
    NSData *original = [NSData dataWithContentsOfFile:file];
    call_ptm(@[@"preview", file], ^(BOOL ok, NSString *text) {
        self->previewing = NO;
        self->load.enabled = self->example.enabled = !self->isolated;
        NSData *bytes = ok ? [NSData dataWithContentsOfFile:file] : nil;
        NSDictionary *plan = object(bytes);
        if (!ok || !plan || ![plan[@"steps"] isKindOfClass:NSArray.class] || ![bytes isEqualToData:original]) {
            self->plan_title.stringValue = @"无法载入";
            NSString *message = ok ? @"计划内容发生变化，请重新载入" : text;
            show_text(self->preview, message);
            [self notify:message error:YES];
            return;
        }
        self->candidate = file;
        self->candidate_bytes = bytes;
        self->plan_title.stringValue = file.lastPathComponent;
        show_text(self->preview, [self describe:plan frozen:NO]);
        BOOL live=[plan[@"adapter"] isEqual:@"godot_metal_ac_v1"];
#ifdef PTM_FIELD_ONLY
        self->start.enabled = NO;
#else
        self->start.enabled = !live;
#endif
        if(live)show_text(self->preview,[NSString stringWithFormat:@"%@\n\n%@",text,[self describe:plan frozen:NO]]);
        [self refresh:nil];
        [self notify:text error:NO];
    });
}

- (void)load_plan:(id)sender {
    if (isolated && (!testing || sender != example || run)) return;
    if (sender == example) {
        if (!sample) [self notify:@"未找到内置计划" error:YES];
        else [self validate_plan:sample];
        return;
    }
    NSOpenPanel *dialog = [NSOpenPanel openPanel];
    dialog.title = @"载入 JSON 试验计划";
    dialog.prompt = @"预览";
    [dialog beginSheetModalForWindow:panel completionHandler:^(NSModalResponse result) {
        if (result == NSModalResponseOK) [self validate_plan:dialog.URL.path];
    }];
}

- (void)confirm:(NSString *)question info:(NSString *)info choice:(NSString *)verb action:(dispatch_block_t)action {
    NSAlert *alert = [NSAlert new];
    alert.messageText = question;
    alert.informativeText = info;
    [alert addButtonWithTitle:@"取消"];
    [alert addButtonWithTitle:verb];
    [alert beginSheetModalForWindow:panel completionHandler:^(NSModalResponse response) {
        if (response == NSAlertSecondButtonReturn) action();
    }];
}

- (void)launch {
    if (isolated && (!testing || ![candidate isEqual:sample] || !fixture_only(object(candidate_bytes)) || run)) return;
    if (!candidate || ![candidate_bytes isEqualToData:[NSData dataWithContentsOfFile:candidate]]) {
        start.enabled = NO;
        [self notify:@"文件已变更，请重新载入计划" error:YES];
        return;
    }
    NSString *directory = testing ? test_run : path(home, NSUUID.UUID.UUIDString);
    NSString *copy = path(directory.stringByDeletingLastPathComponent, [NSUUID.UUID.UUIDString stringByAppendingString:@".json"]);
    NSError *error = nil;
    if (![candidate_bytes writeToFile:copy options:NSDataWritingWithoutOverwriting error:&error]) {
        [self notify:error.localizedDescription error:YES];
        return;
    }
    NSMutableArray *args = [@[@"start", copy, directory] mutableCopy];
    if (previous_run) [args addObject:previous_run];
    launching = YES;
    if (panel.isVisible && !isolated) [self hide];
    start.enabled = load.enabled = example.enabled = NO;
    [self notify:@"正在启动独立后台…" error:NO];
    call_ptm(args.copy, ^(BOOL ok, NSString *text) {
        NSError *remove_error = nil;
        if (![NSFileManager.defaultManager removeItemAtPath:copy error:&remove_error])
            [self notify:remove_error.localizedDescription error:YES];
        self->launching = NO;
        self->load.enabled = self->example.enabled = !self->isolated;
        if (!ok) {
            self->start.enabled = YES;
            [self notify:text error:YES];
            return;
        }
        [self attach:directory];
        [self notify:self->isolated ? @"隔离自测 · 人工操作已禁用" : @"后台已启动，退出界面后试验继续" error:NO];
    });
}

- (void)start_plan:(id)sender {
    if (!start.enabled || !candidate_bytes) return;
    BOOL native = [object(candidate_bytes)[@"adapter"] isEqual:@"native"];
    if (native || run) {
        [self confirm:@"启动新试验？"
                 info:[NSString stringWithFormat:@"%@%@", native ? @"请先确认本机程序、参数和输入均可信。" : @"",
                       run ? @"界面将切换到新试验。原试验保留，运行中的后台会继续工作。" : @""]
               choice:@"确认启动" action:^{ [self launch]; }];
    } else [self launch];
    (void)sender;
}

- (void)decide:(NSButton *)b {
    if (isolated || !run || !b.enabled || command_busy || ![snapshot[@"run_id"] length]) return;
    BOOL resume = [@[@"已暂停", @"保护中"] containsObject:snapshot[@"state"]];
    NSString *action = b == pause ? (resume ? @"continue" : @"pause") :
                       b == stop ? @"stop" : b == retry ? @"retry" : b == revise ? @"revise" : @"end";
    NSDictionary *d = (b == pause || b == stop) ? nil :
        (tabs.selectedSegment == HISTORY ? [self step:[self selected][@"point"]] :
         [self step:snapshot[@"current"]] ?: [self pending]);
    if (!d && b != pause && b != stop) return;
    NSString *point = d[@"id"] ?: @"-", *version = [d[@"version"] stringValue] ?: @"0";
    NSString *target = run, *run_id = snapshot[@"run_id"];
    NSString *verb = [b.title stringByReplacingOccurrencesOfString:@"…" withString:@""];
    dispatch_block_t submit = ^{
        self->command_busy = YES;
        [self refresh:nil];
        call_ptm(@[@"command", target, action, point, version, run_id], ^(BOOL ok, NSString *text) {
            self->command_busy = NO;
            if (![target isEqual:self->run]) return;
            [self refresh:nil];
            NSString *result = @{@"accepted":@"后台已接受", @"duplicate":@"重复指令，未重复执行",
                                 @"rejected":@"已拒绝，请核对点位与请求版本"}[text] ?: text;
            [self notify:[NSString stringWithFormat:@"%@ · %@", verb, result] error:!ok];
            if (ok && b == self->revise && [text isEqual:@"accepted"]) {
                self->previous_run = run_id;
                self->tabs.selectedSegment = PLAN;
                [self change_page:nil];
                [self load_plan:self->load];
            }
        });
    };
    if (b == pause && ![snapshot[@"state"] isEqual:@"保护中"]) { submit(); return; }
    NSString *info = b == stop ? @"停止本场所有新派发，当前实例将受控收尾。" :
                     b == end ? @"结束所选点位，其他独立项继续。" :
                     b == retry ? @"仅批准一次尝试。再次同类失败时仍需决定。" :
                     b == revise ? @"结束当前点位，再选择修订后的计划。新试验需要另行启动。" :
                     @"确认主机与必要保护已恢复后再继续派发。";
    if ((b==end||b==revise)&&d[@"unit"]&&![d[@"unit"] isEqual:@"point"])
        info=@"该项属于配对试验，决定将同时结束本对两侧，并保留缺对记录。";
    NSString *binding = d ? [NSString stringWithFormat:@"点位 %@ · 请求 v%@", point, version] : @"整场";
    [self confirm:[verb stringByAppendingString:@"？"]
             info:[NSString stringWithFormat:@"%@\n%@\n%@\n%@", snapshot[@"name"], snapshot[@"run_id"], binding, info]
           choice:verb action:submit];
}

- (void)service:(id)sender {
    if (isolated) return;
    NSInteger selection = services.indexOfSelectedItem;
    if (selection == 4) {
        NSDictionary *roleInfo=object([NSData dataWithContentsOfFile:path(run,@"roles.json")]);
        NSDictionary *r=[roleInfo[@"pending"] firstObject];
        if(!r||![roleInfo[@"run"] isEqual:snapshot[@"run_id"]]){[self notify:@"当前没有待决组件" error:NO];return;}
        NSArray *request=@[@"command",run,@"retry-role",r[@"role"],[r[@"version"] stringValue],roleInfo[@"run"]];
        [self confirm:@"仅再启动一次此组件？" info:[NSString stringWithFormat:@"%@ 已退出 %@ 次，下一次失败将再次待决。",r[@"role"],r[@"failures"]] choice:@"再试一次" action:^{
            call_ptm(request,^(BOOL ok,NSString *text){[self notify:ok?@"组件请求已登记":text error:!ok];});
        }];return;
    }
    if (selection == 3) {
        NSOpenPanel *dialog = [NSOpenPanel openPanel];
        dialog.canChooseFiles = NO;
        dialog.canChooseDirectories = YES;
        dialog.directoryURL = [NSURL fileURLWithPath:home];
        dialog.prompt = @"查看记录";
        [dialog beginSheetModalForWindow:panel completionHandler:^(NSModalResponse result) {
            if (result != NSModalResponseOK) return;
            NSString *dir = dialog.URL.path;
            if (![NSFileManager.defaultManager fileExistsAtPath:path(dir, @"ledger.sqlite")] ||
                !object([NSData dataWithContentsOfFile:path(dir, @"status.json")])) {
                [self notify:@"目录缺少试验账本或快照" error:YES];
                return;
            }
            [self attach:dir];
            [self notify:@"已切换试验记录" error:NO];
        }];
        return;
    }
    if (!run) { [self notify:@"请先打开试验目录" error:YES]; return; }
    BOOL closing = selection == 2;
    NSString *target = run;
    dispatch_block_t submit = ^{
        if (closing) [self mark:NO];
        call_ptm(@[closing ? @"shutdown" : @"resume", target], ^(BOOL ok, NSString *text) {
            if (![target isEqual:self->run]) return;
            if (ok && !closing && self->panel.isVisible) [self mark:YES];
            [self refresh:nil];
            [self notify:ok ? (closing ? @"后台已关闭，记录已保留" : @"后台已连接") : text error:!ok];
        });
    };
    if (closing) [self confirm:@"关闭此试验的后台？" info:@"运行中的实例可能中断。保留账本，可选择重新连接。"
                        choice:@"关闭后台" action:submit];
    else submit();
    (void)sender;
}

- (void)reveal:(id)sender {
    if (!run) return;
    NSNumber *identifier = [self selected][@"id"];
    NSString *directory = identifier ? path(path(run, @"attempts"), identifier.stringValue) : run;
    [NSWorkspace.sharedWorkspace activateFileViewerSelectingURLs:@[[NSURL fileURLWithPath:directory]]];
    (void)sender;
}

- (NSString *)range {
    switch (scope.indexOfSelectedItem) {
        case 1: return processes.selectedItem ? [NSString stringWithFormat:@"attempt:%ld", (long)processes.selectedTag] : nil;
        case 2: return @"recent";
        case 3:
            if (floor(from.dateValue.timeIntervalSince1970) > floor(to.dateValue.timeIntervalSince1970)) return nil;
            return [NSString stringWithFormat:@"range:%.0f:%.0f", floor(from.dateValue.timeIntervalSince1970),
                    floor(to.dateValue.timeIntervalSince1970)];
        default: return @"all";
    }
}

- (void)export_options:(id)sender {
    processes.enabled = scope.indexOfSelectedItem == 1 && processes.numberOfItems > 0;
    from.enabled = to.enabled = scope.indexOfSelectedItem == 3;
    NSString *range = [self range];
    save.enabled = run && !saving && range && !panel_mode;
    format.enabled = !isolated;
    range_label.stringValue = !run ? @"暂无试验记录" : !range ? @"请选择有效的进程或时间范围" :
        format.indexOfSelectedItem == 3 ? @"原件可能包含敏感信息，仅限本机私有目录。" :
        @"以导出时的记录为准，试验继续运行。";
    range_label.textColor = format.indexOfSelectedItem == 3 ? NSColor.systemOrangeColor : NSColor.secondaryLabelColor;
    (void)sender;
}

- (void)write_export:(NSString *)dest range:(NSString *)range kind:(NSInteger)kind {
    if (!dest || !range || saving || !run) return;
    if (isolated && (kind != 0 || ![dest.stringByDeletingLastPathComponent isEqual:test_out])) return;
    if ([NSFileManager.defaultManager fileExistsAtPath:dest]) {
        [self notify:@"文件已存在，请换用新文件名" error:YES];
        return;
    }
    if (kind == 3) {
        NSURL *dir = [NSURL fileURLWithPath:dest.stringByDeletingLastPathComponent];
        NSNumber *local;
        if (![dir getResourceValue:&local forKey:NSURLVolumeIsLocalKey error:NULL] || !local.boolValue ||
            [NSFileManager.defaultManager isUbiquitousItemAtURL:dir]) {
            [self notify:@"请将私有原件保存到本地目录" error:YES];
            return;
        }
    }
    saving = YES;
    save.enabled = NO;
    NSMutableArray *args = [@[@"export", run, dest, range] mutableCopy];
    if (kind) [args addObject:@[@"", @"text", @"csv", @"private"][kind]];
    NSString *origin = run;
    show_text(export_log, @"正在固定截止位置并导出…");
    call_ptm(args.copy, ^(BOOL ok, NSString *text) {
        self->saving = NO;
        [self export_options:nil];
        if (![origin isEqual:self->run]) return;
        NSString *info = [NSString stringWithFormat:@"%@ · %@\n%@\n\n%@", ok ? @"已导出" : @"导出失败", range, dest, text];
        show_text(self->export_log, info);
        [self notify:ok ? [@"已导出 · " stringByAppendingString:dest.lastPathComponent] : text error:!ok];
    });
}

- (void)export_now:(id)sender {
    if (!save.enabled || !run) return;
    NSInteger kind = format.indexOfSelectedItem;
    NSString *range = [self range];
    if (testing || reconnecting) {
        NSString *name = @[@"all.zip", @"process.zip", @"recent.zip", @"range.zip"][scope.indexOfSelectedItem];
        [self write_export:path(test_out, name) range:range kind:kind];
        return;
    }
    NSSavePanel *dialog = [NSSavePanel savePanel];
    dialog.nameFieldStringValue = [NSString stringWithFormat:@"PTM-%@.%@", snapshot[@"run_id"] ?: @"export",
                                   @[@"zip", @"txt", @"csv", @"zip"][kind]];
    dialog.prompt = @"导出";
    [dialog beginSheetModalForWindow:panel completionHandler:^(NSModalResponse result) {
        if (result == NSModalResponseOK) [self write_export:dialog.URL.path range:range kind:kind];
    }];
    (void)sender;
}

// The UI harness uses the same button actions as the normal menu. It never
// submits an approval and cannot start a user-provided native application.
- (BOOL)capture:(NSString *)name {
    NSView *root = [name isEqual:@"menu.png"] ? item.button : panel.contentView;
    [root layoutSubtreeIfNeeded];
    [panel displayIfNeeded];
    NSBitmapImageRep *rep = [root bitmapImageRepForCachingDisplayInRect:root.bounds];
    if (!rep || !panel.isVisible || !item.isVisible) return NO;
    [root cacheDisplayInRect:root.bounds toBitmapImageRep:rep];
    NSData *png = [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
    return [png writeToFile:path(test_out, name) options:NSDataWritingWithoutOverwriting error:NULL];
}

- (void)test_fail:(NSString *)reason {
    fprintf(stderr, "UI test failed at %lu: %s\n", (unsigned long)test_phase, reason.UTF8String);
    exit_status = 1;
    [self quit:nil];
}

- (void)test_tick:(NSTimer *)timer {
    if (exit_status || NSDate.date.timeIntervalSince1970 > test_deadline) {
        [timer invalidate];
        [self test_fail:exit_status ? notice.stringValue : @"超时"];
        return;
    }
    [self refresh:timer];
    switch (test_phase) {
        case 0:
            if (!item.isVisible || !item.button.window) return;
            [item.button performClick:nil];
            if (!panel.isVisible) { [self test_fail:@"无法展开菜单"]; return; }
            fprintf(stderr, "menu visible=%d panel visible=%d pid=%d\n", item.isVisible, panel.isVisible, getpid());
            if (reconnecting) { test_phase = 3; return; }
            [example performClick:nil];
            break;
        case 1:
            if (previewing || !start.enabled) return;
            if ([NSFileManager.defaultManager fileExistsAtPath:test_run] ||
                ![preview.string containsString:@"independent"] || ![self capture:@"preview.png"]) {
                [self test_fail:@"未能验证载入与启动分离"]; return;
            }
            [start performClick:nil];
            break;
        case 2:
            if (launching || !run || !snapshot) return;
            [item.button performClick:nil];
            if (panel.isVisible) { [self test_fail:@"收起面板失败"]; return; }
            fprintf(stderr, "panel closed run=%s\n", [snapshot[@"run_id"] UTF8String]);
            break;
        case 3:
            if (![self pending] || ![[self step:@"independent"][@"state"] isEqual:@"已完成"]) return;
            if (!panel.isVisible) [item.button performClick:nil];
            if ([snapshot[@"attempts"] count] != 6 || [[self step:@"gate"][@"count"] integerValue] != 3 ||
                ![[snapshot[@"attempts"] lastObject][@"point"] isEqual:@"independent"] ||
                ![[self step:@"recover"][@"state"] isEqual:@"已完成"]) {
                [self test_fail:@"尝试次数或状态不符"]; return;
            }
            if (!reconnecting && ![self capture:@"menu.png"]) { [self test_fail:@"无法记录菜单项"]; return; }
            [evidence performClick:nil];
            break;
        case 4:
            for (NSDictionary *row in filtered) {
                if (![row[@"point"] isEqual:@"gate"] || ![row[@"result"] isEqual:@"中断"] ||
                    ![chain.stringValue containsString:[NSString stringWithFormat:@"#%@", row[@"id"]]]) {
                    [self test_fail:@"待决链缺少本次失败"]; return;
                }
            }
            if (filtered.count != 3 || retry.enabled || stop.enabled || ![impact.stringValue containsString:@"independent 已完成"] ||
                ![left.string containsString:@"phase failure X"] || ![right.string containsString:@"fixture signal X"] ||
                ![self capture:reconnecting ? @"reopened.png" : @"evidence.png"]) {
                [self test_fail:@"待决证据或进程筛选不符"]; return;
            }
            fprintf(stderr, "run=%s %s %s\n", [snapshot[@"run_id"] UTF8String],
                    chain.stringValue.UTF8String, impact.stringValue.UTF8String);
            if (reconnecting) {
                NSDictionary *a = [self selected];
                search.stringValue = [NSString stringWithFormat:@"PID %@", a[@"pid"]];
                [search sendAction:search.action to:search.target];
                if (filtered.count != 1) { [self test_fail:@"进程筛选不符"]; return; }
                NSTimeInterval t = [a[@"started"] doubleValue];
                since.dateValue = [NSDate dateWithTimeIntervalSince1970:t-120];
                until.dateValue = [NSDate dateWithTimeIntervalSince1970:t-60];
                [filter_time performClick:nil];
                if (filtered.count) { [self test_fail:@"时段外记录未排除"]; return; }
                until.dateValue = [NSDate dateWithTimeIntervalSince1970:t+1];
                [until sendAction:until.action to:until.target];
                if (filtered.count != 1 || ![[self selected][@"id"] isEqual:a[@"id"]]) {
                    [self test_fail:@"时段内记录缺失"]; return;
                }
                from.dateValue = since.dateValue;
                to.dateValue = until.dateValue;
                fprintf(stderr, "time filter outside=0 inside=1 selected=%ld\n", (long)[a[@"id"] integerValue]);
            }
            tabs.selectedSegment = RESOURCES;
            [tabs sendAction:tabs.action to:tabs.target];
            break;
        case 5:
            if (![self capture:reconnecting ? @"reopened-resources.png" : @"resources.png"]) {
                [self test_fail:@"无法保存资源面板"]; return;
            }
            tabs.selectedSegment = EXPORT;
            [tabs sendAction:tabs.action to:tabs.target];
            [scope selectItemAtIndex:reconnecting ? 1 : 0];
            [scope sendAction:scope.action to:scope.target];
            if (!save.enabled) { [self test_fail:@"无法选择导出范围"]; return; }
            [save performClick:nil];
            break;
        case 6:
            if (saving) return;
            if (![export_log.string hasPrefix:@"已导出"] ||
                ![self capture:reconnecting ? @"process.png" : @"export.png"]) {
                [self test_fail:@"未取得导出回执"]; return;
            }
            if (reconnecting) {
                [scope selectItemAtIndex:2];
                [scope sendAction:scope.action to:scope.target];
                [save performClick:nil];
            }
            break;
        case 7:
            if (saving) return;
            if (![export_log.string hasPrefix:@"已导出"]) { [self test_fail:@"导出失败"]; return; }
            if (reconnecting) {
                [scope selectItemAtIndex:3];
                [scope sendAction:scope.action to:scope.target];
                [save performClick:nil];
            }
            break;
        case 8:
            if (saving) return;
            if (![export_log.string hasPrefix:@"已导出"] || (reconnecting && ![self capture:@"range.png"])) {
                [self test_fail:@"时段导出失败"]; return;
            }
            [timer invalidate];
            fprintf(stderr, "UI verified mode=%s attempts=6 pending=1\n", reconnecting ? "reopen" : "start");
            [self quit:nil];
            return;
    }
    test_phase++;
}

- (void)applicationDidFinishLaunching:(NSNotification *)note {
    NSArray<NSString *> *args = NSProcessInfo.processInfo.arguments;
    item = [NSStatusBar.systemStatusBar statusItemWithLength:NSVariableStatusItemLength];
    item.button.image = [NSImage imageWithSystemSymbolName:@"waveform.path.ecg" accessibilityDescription:@"梅花试验监测器"];
    item.button.imagePosition = NSImageLeading;
    item.button.target = self;
    item.button.action = @selector(toggle:);
    [self build];
    visibility = dispatch_group_create();
    signal(SIGTERM, SIG_IGN);
    termination = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGTERM, 0, dispatch_get_main_queue());
    __weak PTMMenu *weak_self = self;
    dispatch_source_set_event_handler(termination, ^{
        [weak_self record_close:@"signal"];
        [weak_self quit:nil];
    });
    dispatch_resume(termination);
    home = path([NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES) firstObject],
                @"Plum Test Monitor");
    sample = [NSBundle.mainBundle pathForResource:@"demo" ofType:@"json" inDirectory:@"plans"];
    NSString *mode = args.count > 1 ? args[1] : @"";
    testing = [mode isEqual:@"--self-test"];
    reconnecting = [mode isEqual:@"--reconnect-test"];
    panel_mode = [mode isEqual:@"--panel"];
    NSString *directory = nil;
    isolated = testing || reconnecting || panel_mode;
#ifdef PTM_FIELD_ONLY
    example.hidden = YES;
    start.title = @"仅预览";
#endif
    if (isolated) {
        load.enabled = services.enabled = NO;
        example.enabled = testing;
        if ((testing && args.count != 5) || (reconnecting && args.count != 4) || (panel_mode && args.count < 3) ||
            !args[2].isAbsolutePath || [args[2].stringByResolvingSymlinksInPath hasPrefix:home.stringByResolvingSymlinksInPath]) {
            [self test_fail:@"需要独立的绝对试验目录"]; return;
        }
        test_run = args[2];
        test_out = args.lastObject;
        if (!testing) directory = test_run;
        NSData *input = [NSData dataWithContentsOfFile:testing ? args[3] : path(test_run, @"plan.json")];
        if (!fixture_only(object(input)) || (!panel_mode &&
             (!sample || ![[NSData dataWithContentsOfFile:sample] isEqualToData:input]))) {
            [self test_fail:@"仅允许与内置示例一致的隔离计划"]; return;
        }
        if (!testing && (!owned_directory(directory) ||
            ![NSFileManager.defaultManager fileExistsAtPath:path(directory, @"pids.txt")])) {
            [self test_fail:@"需要正在运行的隔离夹具"]; return;
        }
        if (!panel_mode && (!test_out.isAbsolutePath ||
             ![NSFileManager.defaultManager createDirectoryAtPath:test_out withIntermediateDirectories:YES
                                                       attributes:@{NSFilePosixPermissions:@0700} error:NULL] ||
             !owned_directory(test_out))) {
            [self test_fail:@"测试证据目录不可用"]; return;
        }
    } else {
        NSError *error;
        if (![NSFileManager.defaultManager createDirectoryAtPath:home withIntermediateDirectories:YES
                                                       attributes:@{NSFilePosixPermissions:@0700} error:&error])
            [self notify:error.localizedDescription error:YES];
        NSString *latest = read_text(path(home, @"latest"));
        if (latest.length && [[NSUUID alloc] initWithUUIDString:latest] &&
            [NSFileManager.defaultManager fileExistsAtPath:path(path(home, latest), @"ledger.sqlite")])
            directory = path(home, latest);
    }
    [self attach:directory];
    if (isolated) [self notify:@"隔离自测 · 人工操作已禁用" error:NO];
    if (testing || reconnecting) {
        test_deadline = NSDate.date.timeIntervalSince1970 + 45;
        [NSTimer scheduledTimerWithTimeInterval:.25 target:self selector:@selector(test_tick:) userInfo:nil repeats:YES];
    } else if (panel_mode) {
        [self toggle:nil];
        if (!item.isVisible || !panel.isVisible ||
            ![[NSString stringWithFormat:@"%d %.6f\n", getpid(), NSDate.date.timeIntervalSince1970]
              writeToFile:path(run, @"panel-open.txt") atomically:YES encoding:NSUTF8StringEncoding error:NULL]) {
            [self test_fail:@"面板不可见或标记写入失败"]; return;
        }
        panel_started = YES;
        if(args.count==4 && [args[3] isEqual:@"--capture-status"]){
            test_out=test_run;
            [self refresh:nil];
            if(![self capture:@"status.png"]){[self test_fail:@"未能保存夹具状态画面"];return;}
            [NSTimer scheduledTimerWithTimeInterval:.3 target:self selector:@selector(quit:) userInfo:nil repeats:NO];
        }
        if (args.count > 4 && [args[3] isEqual:@"--seconds"] && args[4].doubleValue > 0)
            [NSTimer scheduledTimerWithTimeInterval:args[4].doubleValue target:self selector:@selector(quit:) userInfo:nil repeats:NO];
    } else if (run) [self hide];
    (void)note;
}

- (void)quit:(id)sender {
    if (quitting) return;
    if (launching) {
        [self notify:@"正在保存启动记录，请稍候再退出" error:NO];
        return;
    }
    quitting = YES;
    [self record_close:[sender isKindOfClass:NSTimer.class] ? @"timer" : @"quit"];
    [ticker invalidate];
    [self withdraw];
    [panel orderOut:nil];
    dispatch_source_cancel(termination);
    [NSStatusBar.systemStatusBar removeStatusItem:item];
    dispatch_group_notify(visibility, dispatch_get_main_queue(), ^{
        [NSApp stop:nil];
        [NSApp postEvent:[NSEvent otherEventWithType:NSEventTypeApplicationDefined location:NSZeroPoint
                                      modifierFlags:0 timestamp:0 windowNumber:0 context:nil subtype:0 data1:0 data2:0]
                 atStart:YES];
    });
    (void)sender;
}

- (void)applicationWillTerminate:(NSNotification *)note {
    [self record_close:@"terminate"];
    [self withdraw];
    (void)note;
}

- (int)exit_status { return exit_status; }
@end

int main(void) {
    @autoreleasepool {
        umask(077);
#ifdef PTM_FIELD_ONLY
        for (NSString *arg in NSProcessInfo.processInfo.arguments) {
            if ([arg isEqual:@"--self-test"] || [arg isEqual:@"--reconnect-test"] ||
                [arg isEqual:@"--panel"]) return 64;
        }
#endif
        NSApplication *app = NSApplication.sharedApplication;
        [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
        PTMMenu *menu = [PTMMenu new];
        app.delegate = menu;
        [app run];
        return menu.exit_status;
    }
}
