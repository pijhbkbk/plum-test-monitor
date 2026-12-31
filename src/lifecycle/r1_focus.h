#pragma once
#include "adapter.h"
static inline long long r1_window_deadline(long long due,long long now){
    // Absolute 50ms phase. Do not add another 50ms to the API's duration,
    // and do not burst when an entire slot was missed.
    if(due<=0||now<due)return due;
    return due+((now-due)/(50*PTM_MS)+1)*(50*PTM_MS);
}
