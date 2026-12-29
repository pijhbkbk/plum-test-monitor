#import <AppKit/AppKit.h>
#import "metrics.h"

/* Sample only the frontmost PID. No window titles, input or accessibility APIs. */
void ptm_environment(pid_t *front_pid, int *thermal) {
    @autoreleasepool {
        CFRunLoopRunInMode(kCFRunLoopDefaultMode, 0, true);
        NSRunningApplication *app = NSWorkspace.sharedWorkspace.frontmostApplication;
        *front_pid = app ? app.processIdentifier : -1;
        *thermal = (int)NSProcessInfo.processInfo.thermalState;
    }
}
