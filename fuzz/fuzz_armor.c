/* Fuzz the armor parser: pgprArmorUnwrap / pgprArmorUnwrapAll for both
 * armor types, and a wrap/unwrap round trip that must reproduce the
 * packets. */
#include <stdio.h>
#include "fuzz_common.h"

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    fuzz_init();
    return 0;
}

static void roundtrip(const char *type, const uint8_t *pkts, size_t pktslen)
{
    char *armor = NULL;
    uint8_t *again = NULL;
    size_t againlen = 0;
    if (pgprArmorWrap(type, NULL, pkts, pktslen, &armor) != PGPR_OK || !armor)
	return;
    if (pgprArmorUnwrap(type, armor, &again, &againlen) != PGPR_OK) {
	fprintf(stderr, "armor round trip: re-unwrap failed (%zu bytes)\n", pktslen);
	abort();
    }
    if (againlen != pktslen || memcmp(again, pkts, pktslen) != 0) {
	fprintf(stderr, "armor round trip: data differs (%zu vs %zu bytes)\n", pktslen, againlen);
	abort();
    }
    free(again);
    free(armor);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char *types[] = { "PUBLIC KEY BLOCK", "SIGNATURE" };
    char *armor = malloc(size + 1);	/* the API takes a C string */
    if (!armor)
	return 0;
    memcpy(armor, data, size);
    armor[size] = 0;
    for (size_t t = 0; t < 2; t++) {
	uint8_t *pkts = NULL;
	size_t pktslen = 0;
	if (pgprArmorUnwrap(types[t], armor, &pkts, &pktslen) == PGPR_OK) {
	    if (pktslen)
		roundtrip(types[t], pkts, pktslen);
	    free(pkts);
	}
	pkts = NULL;
	pktslen = 0;
	if (pgprArmorUnwrapAll(types[t], armor, &pkts, &pktslen) == PGPR_OK)
	    free(pkts);
    }
    free(armor);
    return 0;
}
