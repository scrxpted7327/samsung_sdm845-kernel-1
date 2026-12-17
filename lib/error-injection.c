// SPDX-License-Identifier: GPL-2.0
/* Function-level error injection. Only probe attachment needs this lookup. */
#include <linux/error-injection.h>
#include <linux/kprobes.h>
#include <linux/module.h>

extern const struct error_injection_entry __start_error_injection_whitelist[];
extern const struct error_injection_entry __stop_error_injection_whitelist[];

static int lookup_error_type(unsigned long addr,
			     const struct error_injection_entry *entry,
			     const struct error_injection_entry *end)
{
	/* Skipping the body is only safe before the function prologue. */
	for (; entry < end; entry++)
		if (arch_deref_entry_point((void *)entry->addr) == addr)
			return entry->etype;

	return EI_ETYPE_NONE;
}

int get_injectable_error_type(unsigned long addr)
{
#ifdef CONFIG_MODULES
	struct module *mod;
	int type = EI_ETYPE_NONE;

	/* The module owns its table. Keep it alive throughout the scan. */
	preempt_disable();
	mod = __module_text_address(addr);
	if (mod && mod->num_ei_funcs && mod->state != MODULE_STATE_GOING)
		type = lookup_error_type(addr, mod->ei_funcs,
					 mod->ei_funcs + mod->num_ei_funcs);
	preempt_enable();
	if (mod)
		return type;
#endif
	return lookup_error_type(addr, __start_error_injection_whitelist,
				 __stop_error_injection_whitelist);
}

bool within_error_injection_list(unsigned long addr)
{
	return get_injectable_error_type(addr) != EI_ETYPE_NONE;
}
