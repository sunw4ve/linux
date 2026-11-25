/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Userspace loader. Loads the BPF policy, attaches it, and waits until you stop it with Ctrl-C, or
 * until the kernel stops it for some reason (e.g., a BPF verifier error).
 * 
 * The loader has four main stages:
 * OPEN: prepare the embedded BPF object and example support machinery
 * LOAD: ask the kernel to load the BPF object and verify it (BPF verifier kicks in here)
 * ATTACH: register the custom scheduler and obtain a handle to it
 * STOP: release the handle, then report the exit reason and free the skeleton
 * 
 */
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <scx/common.h>
#include "scx_rr.bpf.skel.h"

static volatile sig_atomic_t stop_requested;

static void request_stop(int signo)
{
    (void)signo;
    stop_requested = 1;
}

int main(void)
{
    struct sigaction sa = { .sa_handler = request_stop };
    struct scx_rr *skel;
    struct bpf_link *link;
    int status;

    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGINT, &sa, NULL) || sigaction(SIGTERM, &sa, NULL)) {
        perror("sigaction");
        return 1;
    }

    skel = SCX_OPS_OPEN(rr_ops, scx_rr);
    SCX_OPS_LOAD(skel, rr_ops, scx_rr, uei);
    link = SCX_OPS_ATTACH(skel, rr_ops, scx_rr);

    puts("rr attached: shared FIFO; Ctrl-C to stop");
    fflush(stdout);

    while (!stop_requested && !UEI_EXITED(skel, uei))
        sleep(1);

    /* Treat an unexpected kernel-initiated exit as a failed test. */
    status = stop_requested ? 0 : 1;
    bpf_link__destroy(link);
    (void)UEI_REPORT(skel, uei);
    scx_rr__destroy(skel);
    return status;
}
