/* SPDX-License-Identifier: GPL-2.0 */
#include <scx/common.bpf.h>
#include "hint.h"

#define DEBUG_RR 1

char _license[] SEC("license") = "GPL";

#define RR_DSQ 0 // ID of our shared FIFO queue
#define RR_SLICE_NS (20ULL * 1000 * 1000) // 10ms

// what does this do? note to self figure it out later. i think it is a logging mechanism
UEI_DEFINE(uei);

/* 
 * use linux default cpu-selection helpet to select/wake a cpu, but don't enqueue the task into its
 * local queue yet
 * 
 * btw, BPF_STRUCT_OPS is a macro that defines a function that can be called from BPF programs.
 * aka it declares a BPF function as one of the callbacks in a kernel struct_ops table
 */

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(max_entries, NUM_SLOTS);
	__type(key, __u32);
	__type(value, struct hint);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} hint_slots SEC(".maps");

// used for DEBUG_RR (printing milestone for week of 12/8)
static u32 last_owner;
static u32 last_value;

s32 BPF_STRUCT_OPS(rr_select_cpu, struct task_struct *p,
                   s32 prev_cpu, u64 wake_flags)
{
    bool is_idle = false;

    /* Select/wake a CPU, but let enqueue() place the task in our FIFO. */
    return scx_bpf_select_cpu_dfl(p, prev_cpu, wake_flags, &is_idle);
}

/*
 * append a task to our FIFO queue and give it a 10ms budget
 */
void BPF_STRUCT_OPS(rr_enqueue, struct task_struct *p, u64 enq_flags)
{
    /* Zero insertion flags: append to the tail, with a fresh budget. */
    // passing 0 insertion flag requests ordinary tail insertion
    // passing RR_SLICE_NS as the slice argument requests a 10ms budget for the task
    
    // the helper, scx_bpf_dsq_insert(), will automatically set the task's budget
    // to 10ms and enqueue it into the FIFO queue

    // this call right here is really the central policy line
    scx_bpf_dsq_insert(p, RR_DSQ, RR_SLICE_NS, 0);

    if (DEBUG_RR) {
        /*
        * Debug read of hint_slots[0]: no indexing, no policy. Log only when the
        * contents change so trace_pipe isn't flooded on every enqueue.
        */
        u32 key = 0;
        struct hint *h = bpf_map_lookup_elem(&hint_slots, &key);

        if (h) {
            u32 owner = h->owner_tid;
            u32 value = h->value;

            // only print on updates to the slot
            if (owner != last_owner || value != last_value) {
                last_owner = owner;
                last_value = value;
                bpf_printk("rr: hint_slots[0] owner_tid=%u value=%u", owner, value);
            }
        }
    }
}

/*
 * ask the kernel to move a suitable queued task to this specific CPU's local queue
 */
void BPF_STRUCT_OPS(rr_dispatch, s32 cpu, struct task_struct *prev)
{
    /* The v7.0 helper takes ONE argument. Honor CPU eligibility. */
    scx_bpf_dsq_move_to_local(RR_DSQ);
}

/* 
 * creates our shared queue. RR_DSQ is its ID, -1 means no preferred NUMA node for allocating it
 * NUMA: non uniform memory access, so we don't want to force it to a specific node. i.e,
 * we want it to be allocated on any node that has free memory, not just a specific one. 
 */
s32 BPF_STRUCT_OPS_SLEEPABLE(rr_init)
{
    // returns a negative error code if the queue creation fails, or 0 if it succeeds
    return scx_bpf_create_dsq(RR_DSQ, -1);
}

// record why the scheduler stopped, so the loader can report it
void BPF_STRUCT_OPS(rr_exit, struct scx_exit_info *ei)
{
    UEI_RECORD(uei, ei);
}

SCX_OPS_DEFINE(rr_ops,
    .select_cpu = (void *)rr_select_cpu,
    .enqueue    = (void *)rr_enqueue,
    .dispatch   = (void *)rr_dispatch,
    .init       = (void *)rr_init,
    .exit       = (void *)rr_exit,
    .flags      = 0,
    .name       = "rr");
