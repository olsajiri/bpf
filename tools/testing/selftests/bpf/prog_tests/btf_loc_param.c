// SPDX-License-Identifier: GPL-2.0
#include <test_progs.h>
#include <bpf/btf.h>

/*
 * The BTF_KIND_LOC_PARAM name is the section the address is relative
 * to, so only the address location is allowed to have one.
 */
static int load_loc_param(__u32 flags, const char *name)
{
	struct btf_type *t;
	struct btf *btf;
	int name_off, id, err = -1;

	btf = btf__new_empty();
	if (!ASSERT_OK_PTR(btf, "btf__new_empty"))
		return -1;

	/* The string is added first, new type must stay the last one. */
	name_off = btf__add_str(btf, name);
	if (!ASSERT_GT(name_off, 0, "btf__add_str"))
		goto out;

	id = btf__add_loc_param(btf, 8, flags);
	if (!ASSERT_GT(id, 0, "btf__add_loc_param"))
		goto out;
	if (!ASSERT_OK(btf__add_loc_param_value(btf, 0x40), "value_lo"))
		goto out;
	if (!ASSERT_OK(btf__add_loc_param_value(btf, 0), "value_hi"))
		goto out;

	/* There's no libbpf interface to set the LOC_PARAM name. */
	t = (struct btf_type *)btf__type_by_id(btf, id);
	t->name_off = name_off;

	err = btf__load_into_kernel(btf);
out:
	btf__free(btf);
	return err;
}

void test_btf_loc_param(void)
{
	if (test__start_subtest("addr_section"))
		ASSERT_OK(load_loc_param(BTF_LOC_PARAM_ADDR | BTF_LOC_PARAM_CONST, ".data"),
			  "load_addr_section");

	if (test__start_subtest("const_name"))
		ASSERT_EQ(load_loc_param(BTF_LOC_PARAM_CONST, ".data"), -EINVAL,
			  "load_const_name");
}
