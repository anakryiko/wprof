/* SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause) */
/* Copyright (c) 2026 Meta Platforms, Inc. */
#ifndef __EMIT_PYTORCH_H_
#define __EMIT_PYTORCH_H_

#include "strs.h"
#include "pytorch_data.h"

/*
 * PyTorch op inputs (see enum wpytorch_payload) are rendered as one JSON
 * text per key, with an element per op input, e.g. for aten::addmm(bias,
 * mat1, mat2, beta=1, alpha=1):
 *
 *   dims     [[4096],[64,1024],[1024,4096],[],[]]
 *   strides  [[1],[1024,1],[4096,1],[],[]]
 *   types    ["float32","float32","float32","Scalar","Scalar"]
 *   vals     [null,null,null,1,1]
 *
 * Dims and strides of a TensorList are a list of per-tensor arrays, types
 * are tensor dtypes named like in Python (e.g., float32, bfloat16) or
 * Scalar, ScalarList, TensorList and "" for anything else. Vals are JSON
 * values, with non-finite doubles as "inf", "-inf" and "nan" strings and
 * null for inputs without a value. Keys are in payload order, see enum
 * wpytorch_payload.
 */
enum pytorch_input_key {
	PTIK_DIMS,
	PTIK_STRIDES,
	PTIK_TYPES,
	PTIK_VALS,
	NR_PYTORCH_INPUT_KEYS,
};

const char *pytorch_inputs_render(const struct wpytorch_entry_ext *in, enum pytorch_input_key key, struct sbuf *sb);

/* appends a dtype's name, as in inputs.types */
void pytorch_put_dtype(struct sbuf *sb, u8 dtype);

/*
 * Lists of PyTorch comms (see struct wpytorch_comms), rendered as JSON arrays
 * of their first up to WPYTORCH_COMMS_LIST_MAX elements, with their full
 * length in *cnt. Group ranks are start + i * stride, and empty unless the
 * stride is positive.
 */
enum pytorch_comms_list {
	PTCL_GROUP_RANKS,
	PTCL_IN_SPLITS,
	PTCL_OUT_SPLITS,
	NR_PYTORCH_COMMS_LISTS,
};

const char *pytorch_comms_render(const struct wpytorch_entry_ext *ext, enum pytorch_comms_list list, struct sbuf *sb,
				 u64 *cnt);

/* global rank of a send's or recv's peer, -1 if unknown */
s64 pytorch_comms_peer(const char *coll, const struct wpytorch_comms *c);

/*
 * Kineto's Comms Id of a collective call, the same on all of its ranks, from
 * its process group name. Matches PyTorch built with libstdc++.
 */
u64 pytorch_comms_id(const char *pg_name, const struct wpytorch_comms *c);

#endif /* __EMIT_PYTORCH_H_ */
