/*
 * Copyright (c) 2026 Snapdragon-X-Elite-Hackintosh Contributors. All rights reserved.
 * SPDX-License-Identifier: MIT
 *
 * Host ASan/UBSan unit tests for clean-room Qualcomm RPMh SRAM & SMEM
 * hardware sleep-stats parsers.
 */

#include "x1e_rpmh_stats_parser.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <vector>

static void
put_u32(std::vector<uint8_t> &buf, uint32_t off, uint32_t v)
{
	memcpy(buf.data() + off, &v, sizeof(v));
}

static void
put_u64(std::vector<uint8_t> &buf, uint32_t off, uint64_t v)
{
	memcpy(buf.data() + off, &v, sizeof(v));
}

static uint32_t
vec_rd32(const void *ctx, uint32_t off)
{
	const auto *buf = static_cast<const std::vector<uint8_t> *>(ctx);
	assert(off + 4U <= buf->size());
	assert((off & 3U) == 0U);
	uint32_t v = 0U;
	memcpy(&v, buf->data() + off, sizeof(v));
	return v;
}

static void
test_rpmh_sram_be_and_le_tags(void)
{
	uint32_t sram[X1E_RPMH_STATS_WORDS];
	memset(sram, 0, sizeof(sram));

	/* Header words */
	sram[0] = 0x12345678U;
	sram[1] = 0x00000048U;

	/* Record 0 at offset 0x48 (word 18): AOSD in BE/reversed wire order */
	size_t w = 0x48U / 4U;
	sram[w + 0] = X1E_STAT_AOSD_BE;
	sram[w + 1] = 42U;
	sram[w + 2] = 1000U; sram[w + 3] = 0U;
	sram[w + 4] = 2000U; sram[w + 5] = 0U;
	uint64_t aosd_ticks = 19200ULL * 1234ULL; /* 1234 ms */
	sram[w + 6] = (uint32_t)(aosd_ticks & 0xFFFFFFFFULL);
	sram[w + 7] = (uint32_t)(aosd_ticks >> 32);

	/* Record 1 at offset 0x78 (word 30): CXSD in LE order */
	w = 0x78U / 4U;
	sram[w + 0] = X1E_STAT_CXSD_LE;
	sram[w + 1] = 99U;
	uint64_t cxsd_ticks = 19200ULL * 5678ULL;
	sram[w + 6] = (uint32_t)(cxsd_ticks & 0xFFFFFFFFULL);
	sram[w + 7] = (uint32_t)(cxsd_ticks >> 32);

	/* Record 2 at offset 0xA8 (word 42): DDR in BE order */
	w = 0xA8U / 4U;
	sram[w + 0] = X1E_STAT_DDR_BE;
	sram[w + 1] = 7U;
	uint64_t ddr_ticks = 19200ULL * 890ULL;
	sram[w + 6] = (uint32_t)(ddr_ticks & 0xFFFFFFFFULL);
	sram[w + 7] = (uint32_t)(ddr_ticks >> 32);

	x1e_rpmh_sleep_stats_t out{};
	x1e_rpmh_parse_sram_words(sram, X1E_RPMH_STATS_WORDS, &out);

	assert(out.hdr[0] == 0x12345678U && out.hdr[1] == 0x48U);
	assert(out.aosd.found && out.aosd.offset == 0x48U && out.aosd.count == 42U && out.aosd.accumulated_ms == 1234ULL);
	assert(out.cxsd.found && out.cxsd.offset == 0x78U && out.cxsd.count == 99U && out.cxsd.accumulated_ms == 5678ULL);
	assert(out.ddr.found && out.ddr.offset == 0xA8U && out.ddr.count == 7U && out.ddr.accumulated_ms == 890ULL);

	/* Real Yoga Slim 7x X1E80100 lowercase LE layout (0x048 aosd, 0x068 cxsd, 0x088 ddr ) */
	memset(sram, 0, sizeof(sram));
	sram[0x48U / 4U] = X1E_STAT_AOSD_LC_LE;
	sram[0x48U / 4U + 1] = 3U;
	sram[0x68U / 4U] = X1E_STAT_CXSD_LC_LE;
	sram[0x68U / 4U + 1] = 11U;
	sram[0x88U / 4U] = X1E_STAT_DDR_LC_LE;
	sram[0x88U / 4U + 1] = 5U;
	x1e_rpmh_parse_sram_words(sram, X1E_RPMH_STATS_WORDS, &out);
	assert(out.aosd.found && out.aosd.offset == 0x48U && out.aosd.count == 3U);
	assert(out.cxsd.found && out.cxsd.offset == 0x68U && out.cxsd.count == 11U);
	assert(out.ddr.found && out.ddr.offset == 0x88U && out.ddr.count == 5U);

	/* Empty / truncated buffer safety */
	uint32_t tiny[4] = { 1, 2, 3, 4 };
	x1e_rpmh_parse_sram_words(tiny, 4U, &out);
	assert(!out.aosd.found && !out.cxsd.found && !out.ddr.found);
}

static void
test_rpmh_truncated_duplicate_and_wrap(void)
{
	/* A tag too close to the buffer end is ignored rather than read past it. */
	std::vector<uint32_t> words(X1E_RPMH_STATS_WORDS, 0U);
	words[0] = 0xCAFEBABEU;
	words[X1E_RPMH_STATS_WORDS - 4U] = X1E_STAT_AOSD_LE;
	words[X1E_RPMH_STATS_WORDS - 3U] = 1U;
	x1e_rpmh_sleep_stats_t stats{};
	x1e_rpmh_parse_sram_words(words.data(), words.size(), &stats);
	assert(!stats.aosd.found && stats.hdr[0] == 0xCAFEBABEU);

	/* Wrong tags / short input are ignored and output is zeroed. */
	std::vector<uint32_t> bogus(24U, 0U);
	bogus[8] = X1E_TAG_LE('B', 'A', 'D', '!');
	x1e_rpmh_parse_sram_words(bogus.data(), bogus.size(), &stats);
	assert(!stats.aosd.found && !stats.cxsd.found && !stats.ddr.found);
	x1e_rpmh_parse_sram_words(nullptr, 0U, &stats);
	assert(!stats.aosd.found);

	/* First valid record wins over a duplicate; 32-bit count is preserved (wrap). */
	std::vector<uint32_t> dup(X1E_RPMH_STATS_WORDS, 0U);
	const size_t a = 16U, b = 32U;
	dup[a] = X1E_STAT_CXSD_LE;
	dup[a + 1U] = 0xFFFFFFFEU;
	dup[a + 2U] = 100U; dup[a + 3U] = 0U;
	dup[a + 4U] = 200U; dup[a + 5U] = 0U;
	dup[a + 6U] = 19200ULL * 5ULL; dup[a + 7U] = 0U;
	dup[b] = X1E_STAT_CXSD_LE;
	dup[b + 1U] = 7U;
	dup[b + 6U] = 19200ULL * 999ULL;
	x1e_rpmh_parse_sram_words(dup.data(), dup.size(), &stats);
	assert(stats.cxsd.found && stats.cxsd.offset == a * 4U);
	assert(stats.cxsd.count == 0xFFFFFFFEU && stats.cxsd.accumulated_ms == 5ULL);

	/* Parsing the same snapshot twice is stateless and deterministic. */
	x1e_rpmh_sleep_stats_t again{};
	x1e_rpmh_parse_sram_words(dup.data(), dup.size(), &again);
	assert(again.cxsd.found && again.cxsd.offset == stats.cxsd.offset &&
	       again.cxsd.count == stats.cxsd.count &&
	       again.cxsd.accumulated_ms == stats.cxsd.accumulated_ms);
}

static void
test_smem_cached_uncached_layout_and_counter_wrap(void)
{
	const uint32_t sz = 0x10000U;
	std::vector<uint8_t> smem(sz, 0);
	const uint32_t toc = sz - 0x1000U;
	put_u32(smem, toc + 0U, X1E_SMEM_TOC_MAGIC);
	put_u32(smem, toc + 4U, 1U);
	put_u32(smem, toc + 8U, 1U);
	const uint32_t e = toc + 32U;
	const uint32_t p = 0x1000U;
	const uint32_t psz = 0x4000U;
	put_u32(smem, e + 0U, p);
	put_u32(smem, e + 4U, psz);
	put_u32(smem, e + 12U, (uint32_t)X1E_SMEM_HOST_GLOBAL | ((uint32_t)X1E_SMEM_HOST_GLOBAL << 16));
	put_u32(smem, e + 16U, 64U); /* cacheline */
	put_u32(smem, p + 0U, X1E_SMEM_PRT_MAGIC);
	put_u32(smem, p + 4U, (uint32_t)X1E_SMEM_HOST_GLOBAL | ((uint32_t)X1E_SMEM_HOST_GLOBAL << 16));
	put_u32(smem, p + 8U, psz);
	put_u32(smem, p + 12U, 32U + 16U + 8U + 36U); /* free_uncached */
	put_u32(smem, p + 16U, 0x3f00U);              /* free_cached */
	/* Uncached item 606: pad_hdr=8 shifts payload; pad_data=4 trims tail. */
	put_u32(smem, p + 32U + 0U, (uint32_t)X1E_SMEM_ITEM_CANARY | (606U << 16));
	put_u32(smem, p + 32U + 4U, 36U);
	put_u32(smem, p + 32U + 8U, 4U | (8U << 16));
	const uint32_t upay = p + 32U + 16U + 8U;
	put_u32(smem, upay + 4U, 1234U);
	put_u64(smem, upay + 24U, 19200ULL * 5000ULL);
	/* Cached item 607 with 64-byte cacheline header at p + psz - 64. */
	const uint32_t chdr = p + psz - 64U;
	const uint32_t cpay = chdr - 36U;
	put_u32(smem, chdr + 0U, (uint32_t)X1E_SMEM_ITEM_CANARY | (607U << 16));
	put_u32(smem, chdr + 4U, 36U);
	put_u32(smem, chdr + 8U, 4U);
	put_u32(smem, cpay + 4U, 4321U);
	put_u64(smem, cpay + 24U, 19200ULL * 6000ULL);

	x1e_subsys_sleep_stats_t sub{};
	x1e_smem_parse_subsys_stats(vec_rd32, &smem, sz, &sub);
	assert(sub.adsp.found && sub.adsp.count == 1234U && sub.adsp.accumulated_ms == 5000ULL);
	assert(sub.cdsp.found && sub.cdsp.count == 4321U && sub.cdsp.accumulated_ms == 6000ULL);

	/* Two snapshots crossing a 32-bit count wrap preserve 64-bit time delta. */
	std::vector<uint32_t> words(X1E_RPMH_STATS_WORDS, 0U);
	words[8] = X1E_STAT_CXSD_LE;
	words[9] = 0xFFFFFFFEU;
	words[14] = (uint32_t)(19200ULL * 1000ULL);
	words[15] = 0U;
	x1e_rpmh_sleep_stats_t s1{}, s2{};
	x1e_rpmh_parse_sram_words(words.data(), words.size(), &s1);
	words[9] = 5U;
	words[14] = (uint32_t)(19200ULL * 3000ULL);
	x1e_rpmh_parse_sram_words(words.data(), words.size(), &s2);
	assert(s1.cxsd.found && s2.cxsd.found);
	assert(s1.cxsd.count == 0xFFFFFFFEU && s2.cxsd.count == 5U);
	const uint64_t countDelta = ((uint64_t)s2.cxsd.count + (1ULL << 32)) - s1.cxsd.count;
	assert(countDelta == 7ULL);
	assert(s2.cxsd.accumulated_ms - s1.cxsd.accumulated_ms == 2000ULL);
}

static void
test_smem_subsys_stats_parser(void)
{
	const uint32_t sz = 0x10000U;
	std::vector<uint8_t> smem(sz, 0);

	uint32_t toc = sz - 0x1000U;
	put_u32(smem, toc + 0U, X1E_SMEM_TOC_MAGIC);
	put_u32(smem, toc + 4U, 1U);
	put_u32(smem, toc + 8U, 2U); /* 2 partitions: (0,2) ADSP and (global,global) */

	/* Entry 0: APPS <-> ADSP partition at 0x1000, size 0x2000 */
	uint32_t e0 = toc + 32U;
	put_u32(smem, e0 + 0U, 0x1000U);
	put_u32(smem, e0 + 4U, 0x2000U);
	put_u32(smem, e0 + 12U, (uint32_t)X1E_SMEM_HOST_APPS | ((uint32_t)X1E_SMEM_HOST_ADSP << 16));

	/* Entry 1: Global partition at 0x4000, size 0x2000 */
	uint32_t e1 = toc + 32U + 48U;
	put_u32(smem, e1 + 0U, 0x4000U);
	put_u32(smem, e1 + 4U, 0x2000U);
	put_u32(smem, e1 + 12U, (uint32_t)X1E_SMEM_HOST_GLOBAL | ((uint32_t)X1E_SMEM_HOST_GLOBAL << 16));

	/* Populate partition 0 (uncached item 606 = ADSP stats) */
	uint32_t p0 = 0x1000U;
	put_u32(smem, p0 + 0U, X1E_SMEM_PRT_MAGIC);
	put_u32(smem, p0 + 12U, 32U + 16U + 32U); /* free_uncached */
	put_u32(smem, p0 + 16U, 0x2000U);         /* free_cached */
	put_u32(smem, p0 + 32U + 0U, (uint32_t)X1E_SMEM_ITEM_CANARY | (606U << 16));
	put_u32(smem, p0 + 32U + 4U, 32U);
	put_u32(smem, p0 + 32U + 16U + 0U, 1U);      /* version */
	put_u32(smem, p0 + 32U + 16U + 4U, 7631U);   /* count */
	put_u64(smem, p0 + 32U + 16U + 24U, 19200ULL * 59240ULL); /* 59240 ms */

	/* Populate partition 1 (cached item 607 = CDSP stats at top of partition) */
	uint32_t p1 = 0x4000U;
	put_u32(smem, p1 + 0U, X1E_SMEM_PRT_MAGIC);
	put_u32(smem, p1 + 12U, 32U);             /* free_uncached */
	uint32_t c_hdr = 0x2000U - 16U;
	uint32_t c_pay = c_hdr - 32U;
	put_u32(smem, p1 + 16U, c_pay);           /* free_cached */
	put_u32(smem, p1 + c_hdr + 0U, (uint32_t)X1E_SMEM_ITEM_CANARY | (607U << 16));
	put_u32(smem, p1 + c_hdr + 4U, 32U);
	put_u32(smem, p1 + c_pay + 0U, 1U);
	put_u32(smem, p1 + c_pay + 4U, 16U);
	put_u64(smem, p1 + c_pay + 24U, 19200ULL * 42360ULL); /* 42360 ms */

	x1e_subsys_sleep_stats_t sub{};
	x1e_smem_parse_subsys_stats(vec_rd32, &smem, sz, &sub);

	assert(sub.adsp.found && sub.adsp.count == 7631U && sub.adsp.accumulated_ms == 59240ULL);
	assert(sub.cdsp.found && sub.cdsp.count == 16U && sub.cdsp.accumulated_ms == 42360ULL);
	assert(!sub.apss.found && !sub.wpss.found && !sub.modem.found);

	/* Corrupt TOC magic safety */
	put_u32(smem, toc, 0xDEADBEEFU);
	x1e_smem_parse_subsys_stats(vec_rd32, &smem, sz, &sub);
	assert(!sub.adsp.found && !sub.cdsp.found);
}

int
main(void)
{
	test_rpmh_sram_be_and_le_tags();
	test_rpmh_truncated_duplicate_and_wrap();
	test_smem_cached_uncached_layout_and_counter_wrap();
	test_smem_subsys_stats_parser();
	printf("test_rpmh_stats_parser: all assertions passed\n");
	return 0;
}
