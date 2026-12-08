/* Fuzz certificate merging: the input is split into two certificates
 * (the first two bytes give the length of the first one), merged with
 * pgprPubkeyMerge, and the result is parsed again. */
#include "fuzz_common.h"

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    fuzz_init();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    size_t len1;
    if (size < 3)
	return 0;
    pgprSetParseLax(data[2] & 1);
    len1 = ((size_t)data[0] << 8 | data[1]);
    data += 3, size -= 3;
    if (len1 > size)
	len1 = size;
    for (int flags = 0; flags < 2; flags++) {
	uint8_t *merged = NULL;
	size_t mergedlen = 0;
	if (pgprPubkeyMerge(data, len1, data + len1, size - len1, &merged, &mergedlen, flags) == PGPR_OK && merged) {
	    pgprItem key = NULL;
	    if (pgprPubkeyParse(merged, mergedlen, &key, NULL) == PGPR_OK)
		fuzz_touch_item(key);
	    pgprItemFree(key);
	    free(merged);
	}
    }
    pgprSetParseLax(0);
    return 0;
}
