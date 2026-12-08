/* Fuzz certificate parsing: pgprPubkeyParse (strict and lax),
 * pgprPubkeyParseSubkeys, pgprPubkeyCertLen, pgprPubkeyKeyID,
 * pgprPubkeyFingerprint. The first input byte selects lax mode. */
#include "fuzz_common.h"

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    fuzz_init();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    pgprItem key = NULL;
    char *lints = NULL;
    size_t certlen = 0;
    pgprKeyID_t keyid;
    uint8_t *fp = NULL;
    size_t fplen = 0;
    int fpver = 0;

    if (size < 1)
	return 0;
    pgprSetParseLax(data[0] & 1);
    data++, size--;

    (void)pgprPubkeyCertLen(data, size, &certlen);
    (void)pgprPubkeyKeyID(data, size, keyid);
    if (pgprPubkeyFingerprint(data, size, &fp, &fplen, &fpver) == PGPR_OK)
	free(fp);

    if (pgprPubkeyParse(data, size, &key, &lints) == PGPR_OK && key) {
	pgprItem *subkeys = NULL;
	int nsubkeys = 0;
	fuzz_touch_item(key);
	if (pgprPubkeyParseSubkeys(data, size, key, &subkeys, &nsubkeys) == PGPR_OK) {
	    for (int i = 0; i < nsubkeys; i++) {
		fuzz_touch_item(subkeys[i]);
		pgprItemFree(subkeys[i]);
	    }
	    free(subkeys);
	}
    }
    pgprItemFree(key);
    free(lints);
    pgprSetParseLax(0);
    return 0;
}
