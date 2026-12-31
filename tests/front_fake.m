// No NSWorkspace access, NSApplication, window, system setting or permission
// query. The only AppKit-style inputs here are under deterministic test control.
#import <AppKit/AppKit.h>
#import "watch_internal.h"
#include <pthread.h>

extern int front_test_read(void);

@interface PTMFrontApplication : NSObject
@property(nonatomic) pid_t processIdentifier;
@end
@implementation PTMFrontApplication
@end

@interface PTMFrontWorkspace : NSObject
@property(nonatomic, readonly) PTMFrontApplication *frontmostApplication;
@end
@implementation PTMFrontWorkspace
- (PTMFrontApplication *)frontmostApplication {
    int pid = front_test_read();
    if (pid <= 0)
        return nil;
    PTMFrontApplication *app = [PTMFrontApplication new];
    app.processIdentifier = pid;
    return app;
}
@end

int ptm_front_test_pid(void) {
    if (!pthread_main_np() || CFRunLoopGetCurrent() != CFRunLoopGetMain()) {
        fprintf(stderr, "front: getter invoked off main loop\n");
        exit(83);
    }
    PTMFrontApplication *app = [PTMFrontWorkspace new].frontmostApplication;
    return app ? app.processIdentifier : -1;
}
