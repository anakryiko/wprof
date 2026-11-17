/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Copyright (c) 2026 Meta Platforms, Inc. */
#ifndef __CUDA_BPF_H__
#define __CUDA_BPF_H__

struct bpf_state;

/* Returns 1 when targets are ready, 0 if none, or a negative error. */
int cuda_bpf_prepare(void);
int cuda_bpf_attach(struct bpf_state *st);
void cuda_bpf_cleanup(void);

#endif /* __CUDA_BPF_H__ */
