/*
 * openssl-verify: OpenSSL's verdict on the judge's cases (openssl-check.sh).
 *
 * Reads the JSON lines `judge/bin/cases verify|workload <seed>` prints, one
 * case a line ({"class", "what", "pk", "msg", "sig" (hex), "expect"}), and
 * verifies each with OpenSSL's ML-DSA-44: EVP_PKEY_verify_message_init, pure
 * (message-encoding 1, OpenSSL's default), empty context (the default), the
 * 1,312-byte key imported raw. Prints one line per disagreement:
 *
 *   DISAGREE <label> <index> <class> <what> expect=<0|1> openssl=<0|1|err>
 *
 * then `CLASS <label> <class> <cases> <disagreements>` for each class, and a
 * last line `TOTAL <label> <n> valid=<n> invalid=<n> disagree=<n>`.
 * Exit 0 if OpenSSL agrees on every case, 1 on any disagreement, 2 on a
 * usage, input or library error. `openssl-verify --version` prints the
 * library's version and exits 2 if it is older than 3.5 (no ML-DSA).
 *
 * Build: cc -O2 openssl-verify.c -lcrypto (OpenSSL >= 3.5 headers).
 */
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "OpenSSL >= 3.5 is needed for ML-DSA"
#endif

#define PK_BYTES 1312
#define SIG_BYTES 2420

/* The string value of "key" in a flat JSON object line, or NULL. The judge's
 * values are hex or plain identifiers; an escaped quote is skipped over. The
 * value is copied into out (cap bytes, NUL-terminated). */
static const char *field(const char *line, const char *key, char *out,
                         size_t cap)
{
  char pat[64];
  snprintf(pat, sizeof pat, "\"%s\":", key);
  const char *p = strstr(line, pat);
  if (p == NULL)
    return NULL;
  p += strlen(pat);
  while (*p == ' ')
    p++;
  size_t n = 0;
  if (*p == '"')
  {
    p++;
    while (*p && *p != '"')
    {
      if (*p == '\\' && p[1])
        p++;
      if (n + 1 >= cap)
        return NULL;
      out[n++] = *p++;
    }
    if (*p != '"')
      return NULL;
  }
  else
  {
    while (*p && *p != ',' && *p != '}')
    {
      if (n + 1 >= cap)
        return NULL;
      out[n++] = *p++;
    }
  }
  out[n] = 0;
  return out;
}

static int hexval(int c)
{
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'f')
    return c - 'a' + 10;
  if (c >= 'A' && c <= 'F')
    return c - 'A' + 10;
  return -1;
}

/* Decodes hex into out; returns the byte count or -1. */
static long unhex(const char *h, unsigned char *out, size_t cap)
{
  size_t len = strlen(h);
  if (len % 2 != 0 || len / 2 > cap)
    return -1;
  for (size_t i = 0; i < len / 2; i++)
  {
    int a = hexval(h[2 * i]), b = hexval(h[2 * i + 1]);
    if (a < 0 || b < 0)
      return -1;
    out[i] = (unsigned char)(a << 4 | b);
  }
  return (long)(len / 2);
}

/* 1 valid, 0 invalid, -1 an OpenSSL error other than a failed verification. */
static int ossl_verify(EVP_SIGNATURE *alg, const unsigned char *pk,
                       const unsigned char *msg, size_t msglen,
                       const unsigned char *sig, size_t siglen)
{
  int r = -1;
  EVP_PKEY_CTX *ctx = NULL;
  EVP_PKEY *key =
      EVP_PKEY_new_raw_public_key_ex(NULL, "ML-DSA-44", NULL, pk, PK_BYTES);
  if (key == NULL)
    goto done;
  ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
  if (ctx == NULL)
    goto done;
  /* No params: pure ML-DSA (message-encoding 1) with an empty context. */
  if (EVP_PKEY_verify_message_init(ctx, alg, NULL) != 1)
    goto done;
  r = EVP_PKEY_verify(ctx, sig, siglen, msg, msglen);
  if (r != 1)
    r = r == 0 ? 0 : -1;
done:
  ERR_clear_error();
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(key);
  return r;
}

int main(int argc, char **argv)
{
  unsigned long v = OpenSSL_version_num();
  if (argc == 2 && strcmp(argv[1], "--version") == 0)
  {
    printf("%s\n", OpenSSL_version(OPENSSL_VERSION));
    return v >= 0x30500000UL ? 0 : 2;
  }
  if (argc != 2)
  {
    fprintf(stderr, "usage: openssl-verify <label> < cases.jsonl\n"
                    "       openssl-verify --version\n");
    return 2;
  }
  if (v < 0x30500000UL)
  {
    fprintf(stderr, "openssl-verify: %s is older than 3.5 (no ML-DSA)\n",
            OpenSSL_version(OPENSSL_VERSION));
    return 2;
  }
  const char *label = argv[1];
  EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, "ML-DSA-44", NULL);
  if (alg == NULL)
  {
    fprintf(stderr, "openssl-verify: ML-DSA-44 not available\n");
    return 2;
  }

  /* A line holds a 16 KiB message at most (32 KiB of hex) and the rest. */
  size_t cap = 1 << 20;
  char *line = malloc(cap), *hex = malloc(cap);
  unsigned char *msg = malloc(cap / 2), pk[PK_BYTES], sig[SIG_BYTES + 1];
  char cls[64], what[1024], ex[8];
  if (line == NULL || hex == NULL || msg == NULL)
    return 2;

  long n = 0, valid = 0, invalid = 0, disagree = 0;
  enum { MAXCLS = 32 };
  char cname[MAXCLS][64];
  long ccount[MAXCLS], cdis[MAXCLS];
  int ncls = 0;
  while (fgets(line, (int)cap, stdin) != NULL)
  {
    size_t len = strlen(line);
    if (len == 0 || line[len - 1] != '\n')
    {
      fprintf(stderr, "openssl-verify: %s: line %ld too long or cut\n", label,
              n + 1);
      return 2;
    }
    long pkn, sign, msgn;
    if (field(line, "class", cls, sizeof cls) == NULL ||
        field(line, "what", what, sizeof what) == NULL ||
        field(line, "expect", ex, sizeof ex) == NULL ||
        (strcmp(ex, "0") != 0 && strcmp(ex, "1") != 0) ||
        field(line, "pk", hex, cap) == NULL ||
        (pkn = unhex(hex, pk, sizeof pk)) != PK_BYTES ||
        field(line, "sig", hex, cap) == NULL ||
        (sign = unhex(hex, sig, sizeof sig)) != SIG_BYTES ||
        field(line, "msg", hex, cap) == NULL ||
        (msgn = unhex(hex, msg, cap / 2)) < 0)
    {
      fprintf(stderr, "openssl-verify: %s: line %ld is not a case\n", label,
              n + 1);
      return 2;
    }
    int expect = ex[0] == '1';
    int ci = 0;
    while (ci < ncls && strcmp(cname[ci], cls) != 0)
      ci++;
    if (ci == ncls)
    {
      if (ncls == MAXCLS)
      {
        fprintf(stderr, "openssl-verify: too many classes\n");
        return 2;
      }
      memcpy(cname[ncls], cls, sizeof cls);
      ccount[ncls] = cdis[ncls] = 0;
      ncls++;
    }
    ccount[ci]++;
    int got = ossl_verify(alg, pk, msg, (size_t)msgn, sig, (size_t)sign);
    if (expect)
      valid++;
    else
      invalid++;
    if (got != expect)
    {
      disagree++;
      cdis[ci]++;
      printf("DISAGREE %s %ld %s %s expect=%d openssl=%s\n", label, n, cls,
             what, expect, got < 0 ? "err" : got ? "1" : "0");
    }
    n++;
  }
  for (int i = 0; i < ncls; i++)
    printf("CLASS %s %s %ld %ld\n", label, cname[i], ccount[i], cdis[i]);
  printf("TOTAL %s %ld valid=%ld invalid=%ld disagree=%ld\n", label, n, valid,
         invalid, disagree);
  EVP_SIGNATURE_free(alg);
  free(line);
  free(hex);
  free(msg);
  return disagree ? 1 : 0;
}
