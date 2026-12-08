#pragma once

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

#define NUM_SLOTS 1024
#define HINT_SLOT_MASK (NUM_SLOTS - 1)

struct hint {
        __u32 owner_tid;
        __u32 value;
};
