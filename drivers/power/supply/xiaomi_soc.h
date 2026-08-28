/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _XIAOMI_SOC_H
#define _XIAOMI_SOC_H

/* Slow the displayed SOC decline when the gauge reports zero early. */
static inline int xiaomi_low_soc_interval_s(int pack_mv, int cells)
{
	if (pack_mv > 3600 * cells)
		return 60;
	if (pack_mv > 3500 * cells)
		return 45;
	if (pack_mv > 3400 * cells)
		return 30;
	return 10;
}

#endif
