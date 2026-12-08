/* Shared helpers for the libpgpr libFuzzer targets. */
#ifndef PGPR_FUZZ_COMMON_H
#define PGPR_FUZZ_COMMON_H

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "pgpr.h"

/* fixed "now" so that expiry checks are reproducible */
#define PGPR_FUZZ_NOW ((int64_t)1765000000)

static inline void fuzz_init(void)
{
    if (pgprInitCrypto() != PGPR_OK)
	abort();
    pgprSetFixedTime(PGPR_FUZZ_NOW);
}

/* touch all getters of an item, the results are not interesting */
static inline void fuzz_touch_item(pgprItem item)
{
    volatile size_t sink = 0;
    size_t len = 0;
    int ver = 0;
    const uint8_t *p;
    const char *s;

    if (!item)
	return;
    sink += pgprItemTag(item) + pgprItemSignatureType(item) + pgprItemPubkeyAlgo(item);
    sink += pgprItemPubkeyAlgoInfo(item) + pgprItemHashAlgo(item) + pgprItemVersion(item);
    sink += (size_t)pgprItemCreationTime(item) + (size_t)pgprItemModificationTime(item);
    sink += (size_t)pgprItemExpirationTime(item);
    if ((p = pgprItemKeyID(item)) != NULL)
	sink += p[0] + p[7];
    if ((p = pgprItemKeyFingerprint(item, &len, &ver)) != NULL && len)
	sink += p[0] + p[len - 1];
    if ((s = pgprItemUserID(item)) != NULL)
	sink += strlen(s);
    if ((p = pgprItemHashHeader(item, &len)) != NULL && len)
	sink += p[0] + p[len - 1];
    if ((p = pgprItemHashTrailer(item, &len)) != NULL && len)
	sink += p[0] + p[len - 1];
    (void)sink;
}

#endif
