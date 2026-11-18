/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Copyright (c) 2025 Meta Platforms, Inc. */
#ifndef __EMIT_H_
#define __EMIT_H_

#include "utils.h"
#include "wprof.h"
#include "env.h"

int init_emit(struct worker_state *w);
int emit_trace(struct worker_state *w);
u64 session_track_uuid(void);

struct wcuda_device;
const char *cuda_pci_bus_id_str(const struct wcuda_device *d);

#endif /* __EMIT_H_ */
