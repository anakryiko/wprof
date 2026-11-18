// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2026 Meta Platforms, Inc. */
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "utils.h"
#include "json.h"
#include "emit_pytorch.h"

/*
 * Tensor dtype names, indexed by c10::ScalarType. The enum is generated, in
 * order, from AT_FORALL_SCALAR_TYPES_WITH_COMPLEX_AND_QINTS (in
 * torch/headeronly/core/ScalarType.h), whose order is part of PyTorch's
 * serialization format, so new types only get appended. Names are the Python
 * dtype names (torch.<name>, see c10::getDtypeNames()). Entry comments are the
 * ScalarType enumerators.
 */
static const char *const pytorch_dtype_names[] = {
	[0] = "uint8",				/* Byte */
	[1] = "int8",				/* Char */
	[2] = "int16",				/* Short */
	[3] = "int32",				/* Int */
	[4] = "int64",				/* Long */
	[5] = "float16",			/* Half */
	[6] = "float32",			/* Float */
	[7] = "float64",			/* Double */
	[8] = "complex32",			/* ComplexHalf */
	[9] = "complex64",			/* ComplexFloat */
	[10] = "complex128",			/* ComplexDouble */
	[11] = "bool",				/* Bool */
	[12] = "qint8",				/* QInt8 */
	[13] = "quint8",			/* QUInt8 */
	[14] = "qint32",			/* QInt32 */
	[15] = "bfloat16",			/* BFloat16 */
	[16] = "quint4x2",			/* QUInt4x2 */
	[17] = "quint2x4",			/* QUInt2x4 */
	[18] = "bits1x8",			/* Bits1x8 */
	[19] = "bits2x4",			/* Bits2x4 */
	[20] = "bits4x2",			/* Bits4x2 */
	[21] = "bits8",				/* Bits8 */
	[22] = "bits16",			/* Bits16 */
	[23] = "float8_e5m2",			/* Float8_e5m2 */
	[24] = "float8_e4m3fn",			/* Float8_e4m3fn */
	[25] = "float8_e5m2fnuz",		/* Float8_e5m2fnuz */
	[26] = "float8_e4m3fnuz",		/* Float8_e4m3fnuz */
	[27] = "uint16",			/* UInt16 */
	[28] = "uint32",			/* UInt32 */
	[29] = "uint64",			/* UInt64 */
	[30] = "uint1",				/* UInt1 */
	[31] = "uint2",				/* UInt2 */
	[32] = "uint3",				/* UInt3 */
	[33] = "uint4",				/* UInt4 */
	[34] = "uint5",				/* UInt5 */
	[35] = "uint6",				/* UInt6 */
	[36] = "uint7",				/* UInt7 */
	[37] = "int1",				/* Int1 */
	[38] = "int2",				/* Int2 */
	[39] = "int3",				/* Int3 */
	[40] = "int4",				/* Int4 */
	[41] = "int5",				/* Int5 */
	[42] = "int6",				/* Int6 */
	[43] = "int7",				/* Int7 */
	[44] = "float8_e8m0fnu",		/* Float8_e8m0fnu */
	[45] = "float4_e2m1fn_x2",		/* Float4_e2m1fn_x2 */
	[46] = "bcomplex32",			/* BComplex32 */
	[47] = "float8_e5m3fnu",		/* Float8_e5m3fnu */
	[48] = "float6_e2m3fn_x4",		/* Float6_e2m3fn_x4 */
};

/* reads one payload; past its end it reads zeroes */
struct pt_dec {
	const u8 *p;
	const u8 *end;
};

static u8 pt_dec_byte(struct pt_dec *d)
{
	return d->p < d->end ? *d->p++ : 0;
}

/* unsigned LEB128: 7 bits per byte, low first, top bit set on all but the last byte */
static u64 pt_dec_uvarint(struct pt_dec *d)
{
	u64 v = 0;

	for (int shift = 0; d->p < d->end && shift < 64; shift += 7) {
		u8 b = *d->p++;

		v |= (u64)(b & 0x7f) << shift;
		if (!(b & 0x80))
			break;
	}
	return v;
}

/* zigzag varint: 0, 1, 2, 3, ... -> 0, -1, 1, -2, ... */
static s64 pt_dec_svarint(struct pt_dec *d)
{
	u64 v = pt_dec_uvarint(d);

	return (s64)(v >> 1) ^ -(s64)(v & 1);
}

/* raw little endian IEEE 754 bytes */
static double pt_dec_double(struct pt_dec *d)
{
	u64 bits = 0;
	double v;

	for (int i = 0; i < 8; i++)
		bits |= (u64)pt_dec_byte(d) << (i * 8);
	memcpy(&v, &bits, sizeof(v));
	return v;
}

static void pt_put_int(struct sbuf *sb, s64 v)
{
	/* 20 decimal digits + NUL */
	char buf[21], *p;

	if (v < 0)
		sbuf_putc(sb, '-');
	p = json_decimal(buf, sizeof(buf), v < 0 ? 0ULL - v : v);
	sbuf_append(sb, p, buf + sizeof(buf) - 1 - p);
}

static void pt_put_dims(struct sbuf *sb, struct pt_dec *d, int n)
{
	sbuf_putc(sb, '[');
	for (int i = 0; i < n; i++) {
		if (i)
			sbuf_putc(sb, ',');
		pt_put_int(sb, pt_dec_uvarint(d));
	}
	sbuf_putc(sb, ']');
}

/* JSON number that stays a float, i.e. 1.0 rather than 1; non-finite values as strings */
static void pt_put_double(struct sbuf *sb, double v)
{
	char buf[32];
	int n;

	if (isnan(v)) {
		sbuf_append(sb, "\"nan\"", 5);
		return;
	}
	if (isinf(v)) {
		if (v < 0)
			sbuf_append(sb, "\"-inf\"", 6);
		else
			sbuf_append(sb, "\"inf\"", 5);
		return;
	}
	n = snprintf(buf, sizeof(buf), "%.17g", v);
	sbuf_append(sb, buf, n);
	if (strspn(buf, "-0123456789") == n)
		sbuf_append(sb, ".0", 2);
}

static void pt_put_scalar(struct sbuf *sb, struct pt_dec *d, int kind)
{
	if (kind == WPYTORCH_IN_INT)
		pt_put_int(sb, pt_dec_svarint(d));
	else if (kind == WPYTORCH_IN_DOUBLE)
		pt_put_double(sb, pt_dec_double(d));
	else if (pt_dec_byte(d))
		sbuf_append(sb, "true", 4);
	else
		sbuf_append(sb, "false", 5);
}

/* renders key's JSON text for all inputs into sb, decoding the tags payload along with key's payload */
const char *pytorch_inputs_render(const struct wpytorch_entry_ext *in, enum pytorch_input_key key, struct sbuf *sb)
{
	const u8 *p = (const void *)(in + 1);
	struct pt_dec tags = { p, p + in->lens[WPYTORCH_PAYLOAD_TAGS] };
	int payload = WPYTORCH_PAYLOAD_DIMS + key;
	struct pt_dec d;
	u64 cnt;

	for (int i = 0; i < payload; i++)
		p += in->lens[i];
	d = (struct pt_dec){ p, p + in->lens[payload] };

	sbuf_reset(sb);
	sbuf_putc(sb, '[');
	cnt = pt_dec_uvarint(&tags);
	for (u64 i = 0; i < cnt; i++) {
		u8 tag = pt_dec_byte(&tags);
		int kind = tag & 0xf, rank = tag >> 4;
		u8 ranks[WPYTORCH_INPUT_LIST_MAX];
		u64 n = 0, rec_n = 0;

		if (kind == WPYTORCH_IN_TENSOR_LIST) {
			n = pt_dec_uvarint(&tags);
			rec_n = min(n, WPYTORCH_INPUT_LIST_MAX);
			for (u64 k = 0; k < rec_n; k++)
				ranks[k] = pt_dec_byte(&tags);
		}
		if (i)
			sbuf_putc(sb, ',');

		switch (key) {
		case PTIK_DIMS:
		case PTIK_STRIDES:
			if (kind == WPYTORCH_IN_TENSOR) {
				pt_put_dims(sb, &d, rank);
			} else if (kind == WPYTORCH_IN_TENSOR_LIST) {
				sbuf_putc(sb, '[');
				for (u64 k = 0; k < rec_n; k++) {
					if (k)
						sbuf_putc(sb, ',');
					pt_put_dims(sb, &d, ranks[k]);
				}
				sbuf_putc(sb, ']');
			} else {
				sbuf_append(sb, "[]", 2);
			}
			break;
		case PTIK_TYPES:
			switch (kind) {
			case WPYTORCH_IN_TENSOR: {
				u8 dtype = pt_dec_byte(&d);

				if (dtype < ARRAY_SIZE(pytorch_dtype_names) && pytorch_dtype_names[dtype]) {
					sbuf_putc(sb, '"');
					sbuf_append(sb, pytorch_dtype_names[dtype], strlen(pytorch_dtype_names[dtype]));
					sbuf_putc(sb, '"');
				} else {
					sbuf_appendf(sb, "\"ScalarType%u\"", dtype);
				}
				break;
			}
			case WPYTORCH_IN_TENSOR_LIST:
				sbuf_append(sb, "\"TensorList\"", 12);
				break;
			case WPYTORCH_IN_INT:
			case WPYTORCH_IN_DOUBLE:
			case WPYTORCH_IN_BOOL:
			case WPYTORCH_IN_SCALAR:
				sbuf_append(sb, "\"Scalar\"", 8);
				break;
			case WPYTORCH_IN_INT_LIST:
			case WPYTORCH_IN_DOUBLE_LIST:
			case WPYTORCH_IN_BOOL_LIST:
				sbuf_append(sb, "\"ScalarList\"", 12);
				break;
			default:
				sbuf_append(sb, "\"\"", 2);
				break;
			}
			break;
		default:
			switch (kind) {
			case WPYTORCH_IN_INT:
			case WPYTORCH_IN_DOUBLE:
			case WPYTORCH_IN_BOOL:
				pt_put_scalar(sb, &d, kind);
				break;
			case WPYTORCH_IN_INT_LIST:
			case WPYTORCH_IN_DOUBLE_LIST:
			case WPYTORCH_IN_BOOL_LIST:
				n = pt_dec_uvarint(&d);
				rec_n = min(n, WPYTORCH_INPUT_LIST_MAX);
				sbuf_putc(sb, '[');
				for (u64 k = 0; k < rec_n; k++) {
					if (k)
						sbuf_putc(sb, ',');
					/* list kinds are their element kinds + 3 */
					pt_put_scalar(sb, &d, kind - 3);
				}
				sbuf_putc(sb, ']');
				break;
			default:
				sbuf_append(sb, "null", 4);
				break;
			}
			break;
		}
	}
	sbuf_putc(sb, ']');
	return sbuf_str(sb);
}
