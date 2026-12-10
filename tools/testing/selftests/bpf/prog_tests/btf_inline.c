// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026, Oracle and/or its affiliates. */

#include <test_progs.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>

#define BTF_SYSFS_DIR		"/sys/kernel/btf"
#define BTF_INLINE_SUFFIX	".inline"

struct inline_btf {
	struct btf *vmlinux_btf;
	struct btf *btf;
	struct btf *inline_btf;
};

static void inline_btf_close(struct inline_btf *ib)
{
	btf__free(ib->inline_btf);
	btf__free(ib->btf);
	btf__free(ib->vmlinux_btf);
}

/*
 * Open bpf_testmod inline BTF, returns 0 on success, < 0 on failure
 * and > 0 when there's no inline BTF and the test should be skipped.
 */
static int inline_btf_open(struct inline_btf *ib)
{
	int err;

	memset(ib, 0, sizeof(*ib));

	ib->vmlinux_btf = btf__load_vmlinux_btf();
	if (!ASSERT_OK_PTR(ib->vmlinux_btf, "vmlinux_btf"))
		return -1;

	ib->btf = btf__parse_split(BTF_SYSFS_DIR "/bpf_testmod", ib->vmlinux_btf);
	if (!ASSERT_OK_PTR(ib->btf, "bpf_testmod_btf"))
		return -1;

	ib->inline_btf = btf__parse_split(BTF_SYSFS_DIR "/bpf_testmod" BTF_INLINE_SUFFIX,
					  ib->btf);
	err = libbpf_get_error(ib->inline_btf);
	if (err)
		ib->inline_btf = NULL;
	/* pahole may not have inline BTF feature support. */
	if (err == -ENOENT)
		return 1;
	if (!ASSERT_OK(err, "parse_inline_btf"))
		return -1;
	return 0;
}

/*
 * Find the location of @inline_func in the inline.text LOCSEC, returns
 * NULL with @skip set when there's no such LOCSEC.
 */
static const struct btf_loc *inline_btf_find_loc(struct inline_btf *ib,
						 const char *inline_func, bool *skip)
{
	int locsec_id, func_id, n, i;
	const struct btf_type *t;
	struct btf_loc *l;

	locsec_id = btf__find_by_name_kind(ib->inline_btf, "inline.text", BTF_KIND_LOCSEC);
	if (locsec_id < 0) {
		*skip = true;
		return NULL;
	}
	func_id = btf__find_by_name_kind(ib->inline_btf, inline_func, BTF_KIND_FUNC);
	if (!ASSERT_GT(func_id, 0, "inline_caller_func"))
		return NULL;
	t = btf__type_by_id(ib->inline_btf, locsec_id);
	n = btf_vlen(t);
	for (i = 0, l = btf_locsec_locs(t); i < n; i++, l++) {
		if (l->func == func_id)
			return l;
	}
	ASSERT_TRUE(false, "found_loc");
	return NULL;
}

/*
 * For a specific inline site, verify we have the right function,
 * loc proto and loc param representation and that the offset is
 * reasonable given the caller where it was inlined.
 */
static void test_reg(void)
{
	const char *inline_caller = "bpf_testmod_test_write";
	const char *inline_func = "testmod_inline_len";
	unsigned long long caller_addr, base_addr;
	const struct btf_loc_param *lp;
	const struct btf_loc *l;
	const struct btf_type *t;
	struct inline_btf ib;
	bool skip = false;
	const __u32 *p;
	int err;

	/* LOCSEC offsets are relative to the ELF section base. */
	base_addr = module_get_base_addr_sec("bpf_testmod", ".text");
	if (!ASSERT_NEQ(base_addr, 0, "base_addr_nonzero"))
		return;

	if (!ASSERT_OK(kallsyms_find(inline_caller, &caller_addr),
		       "find_inline_caller"))
		return;
	if (!ASSERT_NEQ(caller_addr, 0, "caller_addr_nonzero"))
		return;
	if (!ASSERT_GE(caller_addr, base_addr, "caller_addr_ge_base_addr"))
		return;
	caller_addr -= base_addr;

	err = inline_btf_open(&ib);
	if (err) {
		skip = err > 0;
		goto out;
	}
	l = inline_btf_find_loc(&ib, inline_func, &skip);
	if (!l)
		goto out;
	if (!ASSERT_GT(l->loc_proto, 0, "loc_proto_id"))
		goto out;
	if (!ASSERT_GT(l->offset, 0, "loc_offset"))
		goto out;
	t = btf__type_by_id(ib.inline_btf, l->loc_proto);
	if (!ASSERT_OK_PTR(t, "loc_proto_ptr"))
		goto out;
	if (!ASSERT_EQ(btf_vlen(t), 1, "loc_proto_one_param"))
		goto out;
	p = btf_loc_proto_params(t);
	if (!ASSERT_GT(*p, 0, "loc_proto_has_loc_param"))
		goto out;
	t = btf__type_by_id(ib.inline_btf, *p);
	if (!ASSERT_OK_PTR(t, "loc_param_ptr"))
		goto out;
	lp = btf_loc_param(t);
	if (!ASSERT_TRUE(lp->flags & BTF_LOC_PARAM_REG, "param_has_reg"))
		goto out;
	if (!ASSERT_GT(l->offset, caller_addr, "inline_gt_caller"))
		goto out;
	/* simple sanity test to roughly ensure inline site still in function */
	if (!ASSERT_LT(l->offset, caller_addr + 512, "inline_in_caller"))
		goto out;
out:
	inline_btf_close(&ib);
	if (skip)
		test__skip();
}

/*
 * The argument of testmod_inline_addr inline site is the address of the
 * bpf_testmod_inline_data module data. The module has no base address
 * the address could be relative to, so verify it's stored as an offset
 * in the section, which is stored in the loc param name, and that we get
 * the data address from it.
 */
static void test_addr(void)
{
	const char *inline_func = "testmod_inline_addr";
	const char *data = "bpf_testmod_inline_data";
	unsigned long long data_addr, base_addr, addr;
	const struct btf_loc_param *lp;
	const struct btf_loc *l;
	const struct btf_type *t;
	struct inline_btf ib;
	bool skip = false;
	const char *sec;
	const __u32 *p;
	int err;

	err = inline_btf_open(&ib);
	if (err) {
		skip = err > 0;
		goto out;
	}
	l = inline_btf_find_loc(&ib, inline_func, &skip);
	if (!l)
		goto out;
	t = btf__type_by_id(ib.inline_btf, l->loc_proto);
	if (!ASSERT_OK_PTR(t, "loc_proto_ptr"))
		goto out;
	if (!ASSERT_EQ(btf_vlen(t), 1, "loc_proto_one_param"))
		goto out;

	/* The compiler might not describe the argument with an address. */
	p = btf_loc_proto_params(t);
	if (!*p) {
		skip = true;
		goto out;
	}
	t = btf__type_by_id(ib.inline_btf, *p);
	if (!ASSERT_OK_PTR(t, "loc_param_ptr"))
		goto out;
	lp = btf_loc_param(t);
	if (!(lp->flags & BTF_LOC_PARAM_ADDR)) {
		skip = true;
		goto out;
	}

	if (!ASSERT_EQ(lp->flags, BTF_LOC_PARAM_ADDR | BTF_LOC_PARAM_CONST, "param_flags"))
		goto out;
	if (!ASSERT_EQ(t->size, sizeof(void *), "param_size"))
		goto out;
	if (!ASSERT_EQ(btf_vlen(t), 2, "param_vlen"))
		goto out;
	if (!ASSERT_NEQ(t->name_off, 0, "param_has_section"))
		goto out;

	/* The address is relative to the loaded section. */
	sec = btf__name_by_offset(ib.inline_btf, t->name_off);
	if (!ASSERT_OK_PTR(sec, "param_section"))
		goto out;
	base_addr = module_get_base_addr_sec("bpf_testmod", sec);
	if (!ASSERT_NEQ(base_addr, 0, "section_addr_nonzero"))
		goto out;
	addr = base_addr + (((__u64)lp->values[1] << 32) | lp->values[0]);

	/* Data symbols are in kallsyms only with CONFIG_KALLSYMS_ALL. */
	if (kallsyms_find(data, &data_addr) || !data_addr) {
		skip = true;
		goto out;
	}
	ASSERT_EQ(addr, data_addr, "param_addr");
out:
	inline_btf_close(&ib);
	if (skip)
		test__skip();
}

void test_btf_inline(void)
{
	if (!env.has_testmod) {
		test__skip();
		return;
	}

	if (test__start_subtest("reg"))
		test_reg();
	if (test__start_subtest("addr"))
		test_addr();
}
