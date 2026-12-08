/* Fuzz signature parsing and verification: pgprSignatureParse, the hash
 * header/trailer getters, pgprVerifySignatureNoKey, and pgprVerifySignature
 * against real keys (RSA, DSA, ECDSA, EdDSA, ML-DSA hybrids) so fuzzed
 * signature MPIs reach the crypto backend. The keys are read at startup from
 * the libpgpr test suite (PGPR_FUZZ_KEYDIR, default: the source tree). */
#include <stdio.h>
#include "fuzz_common.h"

#ifndef PGPR_FUZZ_KEYDIR
#define PGPR_FUZZ_KEYDIR "test"
#endif

static const char *keyfiles[] = {
    "rsa/rsa2048.key", "dsa/dsa1024.key", "ecdsa/nistp384.key", "eddsa/ed25519.key",
    "mldsa/mldsa65ed25519.key", "mldsa/mldsa87ed448.key", "v5/ed448_v5.key",
    "v5/rsa2048_v5.key", "v3/rsa2048_v4.key",
};
#define NKEYS (sizeof(keyfiles) / sizeof(*keyfiles))
static pgprItem keys[NKEYS];

static char *slurp(const char *path)
{
    FILE *f = fopen(path, "rb");
    char *buf = NULL;
    long n;
    if (!f)
	return NULL;
    if (fseek(f, 0, SEEK_END) == 0 && (n = ftell(f)) >= 0 && fseek(f, 0, SEEK_SET) == 0
	&& (buf = malloc(n + 1)) != NULL) {
	if (fread(buf, 1, n, f) != (size_t)n) {
	    free(buf);
	    buf = NULL;
	} else
	    buf[n] = 0;
    }
    fclose(f);
    return buf;
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    const char *dir = getenv("PGPR_FUZZ_KEYDIR");
    unsigned loaded = 0;
    (void)argc; (void)argv;
    fuzz_init();
    if (!dir)
	dir = PGPR_FUZZ_KEYDIR;
    for (size_t i = 0; i < NKEYS; i++) {
	char path[4096];
	uint8_t *pkts = NULL;
	size_t pktslen = 0;
	char *armor;
	snprintf(path, sizeof(path), "%s/%s", dir, keyfiles[i]);
	if ((armor = slurp(path)) == NULL)
	    continue;
	if (pgprArmorUnwrap("PUBLIC KEY BLOCK", armor, &pkts, &pktslen) == PGPR_OK) {
	    if (pgprPubkeyParse(pkts, pktslen, &keys[i], NULL) == PGPR_OK)
		loaded++;
	    free(pkts);
	}
	free(armor);
    }
    if (!loaded) {
	fprintf(stderr, "fuzz_signature: no keys loaded from %s\n", dir);
	abort();
    }
    return 0;
}

static void verify_with(pgprItem key, pgprItem sig, const uint8_t *data, size_t size)
{
    pgprDigCtx ctx = NULL;
    void *hash = NULL;
    size_t hashlen = 0, hlen = 0, tlen = 0;
    const uint8_t *header, *trailer;
    char *lints = NULL;

    if (pgprDigestInit(pgprItemHashAlgo(sig), &ctx) != PGPR_OK)
	return;
    header = pgprItemHashHeader(sig, &hlen);
    if (header && hlen)
	pgprDigestUpdate(ctx, header, hlen);
    pgprDigestUpdate(ctx, data, size);
    trailer = pgprItemHashTrailer(sig, &tlen);
    if (trailer && tlen)
	pgprDigestUpdate(ctx, trailer, tlen);
    if (pgprDigestFinal(ctx, &hash, &hashlen) != PGPR_OK)
	return;
    (void)pgprVerifySignatureNoKey(sig, hash, hashlen, &lints);
    free(lints);
    lints = NULL;
    if (key) {
	(void)pgprVerifySignature(key, sig, hash, hashlen, &lints);
	free(lints);
    }
    free(hash);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    pgprItem sig = NULL;
    char *lints = NULL;
    static const uint8_t hello[] = "hello\n";

    if (pgprSignatureParse(data, size, &sig, &lints) == PGPR_OK && sig) {
	fuzz_touch_item(sig);
	/* the signed data does not matter for crashes, only the code paths */
	for (size_t i = 0; i < NKEYS; i++)
	    if (keys[i])
		verify_with(keys[i], sig, hello, sizeof(hello) - 1);
    }
    pgprItemFree(sig);
    free(lints);
    return 0;
}
