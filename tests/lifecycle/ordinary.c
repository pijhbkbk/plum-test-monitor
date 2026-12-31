/* The fast path can classify only a narrow ordinary record. Any false result
 * requires the full parser and its original error handling. */
#include "r4_log.h"
#include <stdio.h>
#include <stdlib.h>

static unsigned checks;

static void expect(const char *line, int sender, int server, bool expected) {
    char stamp[80];
    ++checks;
    if (r4_ordinary(line, strlen(line), sender, server, stamp) != expected ||
        (expected && strcmp(stamp, "sample"))) {
        fprintf(stderr, "ordinary classification %u failed\n", checks);
        exit(87);
    }
}

#define BASE "\"messageType\":\"info\",\"eventType\":\"logEvent\",\"timestamp\":\"sample\""
#define PID "\"processID\":42"

int main(void) {
    const char *good="{" BASE "," PID "}";
    expect(good, 16, 42, true);
    expect("{" PID "," BASE ",\"ignored\":1}", 16, 42, true);
    expect(good, 42, 42, false);
    expect(good, 16, 43, false);
    expect("{" BASE "}",16,42,false);
    expect("{" BASE "," PID "," PID "}",16,42,false);
    expect("{" BASE "," PID ",\"finished\":1}",16,42,false);
    expect("{" BASE "," PID ",\"count\":0}",16,42,false);
    expect("{" BASE "," PID ",\"ignored\":[]}",16,42,false);
    expect("{" BASE "," PID ",\"ignored\":9223372036854775808}",16,42,false);
    expect("{" BASE "," PID "} x",16,42,false);
    expect("{" PID ",\"messageType\":\"fault\",\"eventType\":\"logEvent\"}",16,42,false);
    expect("{" PID ",\"messageType\":\"info\",\"eventType\":\"lossEvent\"}",16,42,false);
    printf("ordinary log controls %u\n",checks);
    return 0;
}
