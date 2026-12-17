/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_ERROR_INJECTION_H
#define _LINUX_ERROR_INJECTION_H

#include <linux/compiler.h>
#include <linux/types.h>

enum {
	EI_ETYPE_NONE,
	EI_ETYPE_NULL,
	EI_ETYPE_ERRNO,
	EI_ETYPE_ERRNO_NULL,
};

struct error_injection_entry {
	unsigned long addr;
	int etype;
};

#ifdef CONFIG_FUNCTION_ERROR_INJECTION
/* Only mark functions whose callers can handle an immediate failure. */
#define ALLOW_ERROR_INJECTION(fname, _etype)				\
	static const struct error_injection_entry __used		\
	__attribute__((__section__("_error_injection_whitelist")))	\
	_eil_addr_##fname = {						\
		.addr = (unsigned long)fname,				\
		.etype = EI_ETYPE_##_etype,				\
	}

struct pt_regs;
void override_function_with_return(struct pt_regs *regs);
bool within_error_injection_list(unsigned long addr);
int get_injectable_error_type(unsigned long addr);
#else
#define ALLOW_ERROR_INJECTION(fname, _etype)
static inline bool within_error_injection_list(unsigned long addr)
{
	return false;
}

static inline int get_injectable_error_type(unsigned long addr)
{
	return EI_ETYPE_NONE;
}
#endif

#endif /* _LINUX_ERROR_INJECTION_H */
