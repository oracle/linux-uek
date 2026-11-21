// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (c) 2022, Pensando Systems Inc.
 */

#include <linux/export.h>
#include <linux/of.h>
#include <linux/soc/pensando/pen_secure.h>

static bool secure_mode;
static bool secure_mode_init;

/*
 * U-Boot adds a /secure_mode node with an "enable" property to the
 * device-tree. A missing node or property means non-secure mode.
 */
static bool of_get_secure_mode(void)
{
	struct device_node *np;
	u32 enable = 0;

	np = of_find_node_by_path("/secure_mode");
	if (!np)
		return false;

	if (of_property_read_u32(np, "enable", &enable))
		enable = 0;
	of_node_put(np);

	return enable != 0;
}

bool pen_secure_mode_enabled(void)
{
	if (!secure_mode_init) {
		secure_mode = of_get_secure_mode();
		secure_mode_init = true;
	}

	return secure_mode;
}
EXPORT_SYMBOL_GPL(pen_secure_mode_enabled);
