// SPDX-License-Identifier: MIT
//
// Comprehensive unit test suite for ja4_parser (built with ASan + UBSan).

#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/ja4_parser.h"

static int g_pass = 0;
static int g_fail = 0;

#define ASSERT_TRUE(cond, msg)                                          \
  do {                                                                  \
    if (!(cond)) {                                                      \
      fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
      g_fail++;                                                         \
      return;                                                           \
    }                                                                   \
    g_pass++;                                                           \
  } while (0)

#define ASSERT_STREQ(actual, expected, msg)                                 \
  do {                                                                      \
    const char* _a = (actual);                                              \
    const char* _e = (expected);                                            \
    if (_a == NULL || _e == NULL || strcmp(_a, _e) != 0) {                  \
      fprintf(stderr, "FAIL [%s:%d]: %s\n  actual:   %s\n  expected: %s\n", \
              __FILE__, __LINE__, (msg), _a ? _a : "(null)",                \
              _e ? _e : "(null)");                                          \
      g_fail++;                                                             \
      return;                                                               \
    }                                                                       \
    g_pass++;                                                               \
  } while (0)

#define ASSERT_EQ_INT(actual, expected, msg)                                  \
  do {                                                                        \
    int _a = (int)(actual);                                                   \
    int _e = (int)(expected);                                                 \
    if (_a != _e) {                                                           \
      fprintf(stderr, "FAIL [%s:%d]: %s (actual=%d expected=%d)\n", __FILE__, \
              __LINE__, (msg), _a, _e);                                       \
      g_fail++;                                                               \
      return;                                                                 \
    }                                                                         \
    g_pass++;                                                                 \
  } while (0)

/* ---- Dynamic byte buffer builder for synthetic ClientHello messages ---- */

typedef struct {
  uint8_t* data;
  size_t len;
  size_t cap;
} buf_t;

static void buf_init(buf_t* b) {
  b->data = NULL;
  b->len = 0;
  b->cap = 0;
}

static void buf_free(buf_t* b) {
  free(b->data);
  b->data = NULL;
  b->len = 0;
  b->cap = 0;
}

static void buf_reserve(buf_t* b, size_t add) {
  if (b->len + add > b->cap) {
    size_t ncap = b->cap ? b->cap * 2 : 256;
    while (ncap < b->len + add) {
      ncap *= 2;
    }
    b->data = (uint8_t*)realloc(b->data, ncap);
    if (b->data == NULL) {
      abort();
    }
    b->cap = ncap;
  }
}

static void buf_u8(buf_t* b, uint8_t v) {
  buf_reserve(b, 1);
  b->data[b->len++] = v;
}

static void buf_u16(buf_t* b, uint16_t v) {
  buf_reserve(b, 2);
  b->data[b->len++] = (uint8_t)(v >> 8);
  b->data[b->len++] = (uint8_t)(v & 0xff);
}

static void buf_bytes(buf_t* b, const void* p, size_t n) {
  if (n == 0) {
    return;
  }
  buf_reserve(b, n);
  memcpy(b->data + b->len, p, n);
  b->len += n;
}

static void buf_ext(buf_t* exts, uint16_t type, const uint8_t* payload,
                    uint16_t plen) {
  buf_u16(exts, type);
  buf_u16(exts, plen);
  buf_bytes(exts, payload, plen);
}

static void buf_ext_sni(buf_t* exts, const char* host) {
  buf_t p;
  size_t hlen = strlen(host);
  buf_init(&p);
  buf_u16(&p, (uint16_t)(hlen + 3));
  buf_u8(&p, 0x00);
  buf_u16(&p, (uint16_t)hlen);
  buf_bytes(&p, host, hlen);
  buf_ext(exts, 0x0000, p.data, (uint16_t)p.len);
  buf_free(&p);
}

static void buf_ext_alpn_raw(buf_t* exts, const uint8_t* first_val,
                             uint8_t first_len, const char* second_val) {
  buf_t p;
  size_t slen = second_val ? strlen(second_val) : 0;
  size_t list_len = 1 + (size_t)first_len + (second_val ? (1 + slen) : 0);
  buf_init(&p);
  buf_u16(&p, (uint16_t)list_len);
  buf_u8(&p, first_len);
  buf_bytes(&p, first_val, first_len);
  if (second_val) {
    buf_u8(&p, (uint8_t)slen);
    buf_bytes(&p, second_val, slen);
  }
  buf_ext(exts, 0x0010, p.data, (uint16_t)p.len);
  buf_free(&p);
}

static void buf_ext_alpn_str(buf_t* exts, const char* first,
                             const char* second) {
  buf_ext_alpn_raw(exts, (const uint8_t*)first, (uint8_t)strlen(first), second);
}

static void buf_ext_supported_versions(buf_t* exts, const uint16_t* vers,
                                       size_t n) {
  buf_t p;
  size_t i;
  buf_init(&p);
  buf_u8(&p, (uint8_t)(n * 2));
  for (i = 0; i < n; i++) {
    buf_u16(&p, vers[i]);
  }
  buf_ext(exts, 0x002b, p.data, (uint16_t)p.len);
  buf_free(&p);
}

static void buf_ext_sig_algs(buf_t* exts, const uint16_t* algs, size_t n) {
  buf_t p;
  size_t i;
  buf_init(&p);
  buf_u16(&p, (uint16_t)(n * 2));
  for (i = 0; i < n; i++) {
    buf_u16(&p, algs[i]);
  }
  buf_ext(exts, 0x000d, p.data, (uint16_t)p.len);
  buf_free(&p);
}

static void build_client_hello(buf_t* out, uint16_t legacy_ver,
                               const uint16_t* ciphers, size_t nciphers,
                               const buf_t* exts, int include_exts_field) {
  buf_t body;
  uint8_t random32[32];
  size_t i;

  memset(random32, 0x42, sizeof(random32));
  buf_init(&body);

  buf_u16(&body, legacy_ver);
  buf_bytes(&body, random32, 32);
  buf_u8(&body, 0); /* session_id_len = 0 */

  buf_u16(&body, (uint16_t)(nciphers * 2));
  for (i = 0; i < nciphers; i++) {
    buf_u16(&body, ciphers[i]);
  }

  buf_u8(&body, 1); /* compression_methods_len = 1 */
  buf_u8(&body, 0); /* null compression */

  if (include_exts_field) {
    buf_u16(&body, (uint16_t)(exts ? exts->len : 0));
    if (exts && exts->len > 0) {
      buf_bytes(&body, exts->data, exts->len);
    }
  }

  buf_init(out);
  buf_u8(out, 0x01); /* ClientHello */
  buf_u8(out, (uint8_t)((body.len >> 16) & 0xff));
  buf_u8(out, (uint8_t)((body.len >> 8) & 0xff));
  buf_u8(out, (uint8_t)(body.len & 0xff));
  buf_bytes(out, body.data, body.len);

  buf_free(&body);
}

static void sha256_hex12(const char* s, char out[13]) {
  static const char hex[] = "0123456789abcdef";
  unsigned char d[EVP_MAX_MD_SIZE];
  unsigned int dlen = 0;
  size_t i;
  EVP_Digest(s, strlen(s), d, &dlen, EVP_sha256(), NULL);
  for (i = 0; i < 6; i++) {
    out[i * 2] = hex[d[i] >> 4];
    out[i * 2 + 1] = hex[d[i] & 0x0f];
  }
  out[12] = '\0';
}

/* ---- Test 1: Official JA4.md Example Vectors (JA4, JA4_r, JA4_o, JA4_ro) ----
 */

static void test_official_ja4_md_vector(void) {
  /* Exact ciphers & extensions from FoxIO-LLC/ja4 technical_details/JA4.md,
   * with GREASE values injected to verify GREASE stripping. */
  const uint16_t ciphers[] = {
      0x0a0a, /* GREASE */
      0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
      0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035, 0xfafa /* GREASE */
  };
  const uint16_t vers[] = {0x2a2a, 0x0304, 0x0303};
  const uint16_t sigs[] = {0x0403, 0x0804, 0x0401, 0x0503,
                           0x0805, 0x0501, 0x0806, 0x0601};
  buf_t exts, ch;
  ja4_status_t st;
  ja4_parsed_t* p;
  char raw[512], raw_o[512];
  size_t w = 0;

  buf_init(&exts);
  buf_ext(&exts, 0x1a1a, NULL, 0); /* GREASE */
  buf_ext(&exts, 0x001b, NULL, 0);
  buf_ext_sni(&exts, "example.com");
  buf_ext(&exts, 0x0033, NULL, 0);
  buf_ext_alpn_str(&exts, "h2", "http/1.1");
  buf_ext(&exts, 0x4469, NULL, 0); /* ALPS (old codepoint in JA4.md example) */
  buf_ext(&exts, 0x0017, NULL, 0);
  buf_ext(&exts, 0x002d, NULL, 0);
  buf_ext_sig_algs(&exts, sigs, sizeof(sigs) / sizeof(sigs[0]));
  buf_ext(&exts, 0x0005, NULL, 0);
  buf_ext(&exts, 0x0023, NULL, 0);
  buf_ext(&exts, 0x0012, NULL, 0);
  buf_ext_supported_versions(&exts, vers, sizeof(vers) / sizeof(vers[0]));
  buf_ext(&exts, 0xff01, NULL, 0);
  buf_ext(&exts, 0x000b, NULL, 0);
  buf_ext(&exts, 0x000a, NULL, 0);
  buf_ext(&exts, 0x0015, NULL, 0);
  buf_ext(&exts, 0xeaea, NULL, 0); /* GREASE */

  build_client_hello(&ch, 0x0303, ciphers, sizeof(ciphers) / sizeof(ciphers[0]),
                     &exts, 1);

  p = ja4_parse_client_hello(ch.data, ch.len, JA4_PROTO_TCP, &st);
  ASSERT_EQ_INT(st, JA4_OK, "official vector parse status");
  ASSERT_TRUE(p != NULL, "official vector parsed non-null");

  ASSERT_STREQ(ja4_get_fingerprint(p), "t13d1516h2_8daaf6152771_e5627efa2ab1",
               "official JA4.md JA4");
  ASSERT_STREQ(ja4_get_fingerprint_o(p), "t13d1516h2_acb858a92679_18f69afefd3d",
               "official JA4.md JA4_o");

  ASSERT_EQ_INT(ja4_format_raw(p, raw, sizeof(raw), &w), JA4_OK,
                "format JA4_r");
  ASSERT_EQ_INT(w, ja4_raw_len(p), "JA4_r len matches");
  ASSERT_STREQ(
      raw,
      "t13d1516h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,"
      "c030,cca8,cca9"
      "_0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01"
      "_0403,0804,0401,0503,0805,0501,0806,0601",
      "official JA4.md JA4_r");

  ASSERT_EQ_INT(ja4_format_raw_o(p, raw_o, sizeof(raw_o), &w), JA4_OK,
                "format JA4_ro");
  ASSERT_EQ_INT(w, ja4_raw_o_len(p), "JA4_ro len matches");
  ASSERT_STREQ(raw_o,
               "t13d1516h2_1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,"
               "c014,009c,009d,002f,0035"
               "_001b,0000,0033,0010,4469,0017,002d,000d,0005,0023,0012,002b,"
               "ff01,000b,000a,0015"
               "_0403,0804,0401,0503,0805,0501,0806,0601",
               "official JA4.md JA4_ro");

  /* Buffer too small check */
  ASSERT_EQ_INT(ja4_format_raw(p, raw, 10, &w), JA4_ERR_BUF_TOO_SMALL,
                "JA4_r small buf");
  ASSERT_EQ_INT(ja4_format_raw_o(p, raw_o, 10, &w), JA4_ERR_BUF_TOO_SMALL,
                "JA4_ro small buf");

  ja4_parsed_free(p);
  buf_free(&ch);
  buf_free(&exts);
}

/* ---- Test 2: Official JA4.md vector without signature_algorithms values ----
 */

static void test_official_ja4_md_no_sigalgs(void) {
  const uint16_t ciphers[] = {0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f,
                              0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
                              0xc014, 0x009c, 0x009d, 0x002f, 0x0035};
  const uint16_t vers[] = {0x0304, 0x0303};
  const uint16_t empty_sigs[] = {
      0x3a3a}; /* Only GREASE inside 0x000d -> 0 sigalgs */
  buf_t exts, ch;
  ja4_parsed_t* p;
  char raw[512];

  buf_init(&exts);
  buf_ext(&exts, 0x001b, NULL, 0);
  buf_ext_sni(&exts, "example.com");
  buf_ext(&exts, 0x0033, NULL, 0);
  buf_ext_alpn_str(&exts, "h2", NULL);
  buf_ext(&exts, 0x4469, NULL, 0);
  buf_ext(&exts, 0x0017, NULL, 0);
  buf_ext(&exts, 0x002d, NULL, 0);
  buf_ext_sig_algs(&exts, empty_sigs, 1);
  buf_ext(&exts, 0x0005, NULL, 0);
  buf_ext(&exts, 0x0023, NULL, 0);
  buf_ext(&exts, 0x0012, NULL, 0);
  buf_ext_supported_versions(&exts, vers, 2);
  buf_ext(&exts, 0xff01, NULL, 0);
  buf_ext(&exts, 0x000b, NULL, 0);
  buf_ext(&exts, 0x000a, NULL, 0);
  buf_ext(&exts, 0x0015, NULL, 0);

  build_client_hello(&ch, 0x0303, ciphers, sizeof(ciphers) / sizeof(ciphers[0]),
                     &exts, 1);
  p = ja4_parse_client_hello(ch.data, ch.len, JA4_PROTO_TCP, NULL);
  ASSERT_TRUE(p != NULL, "no-sigalgs parsed");

  /* JA4.md line 173: 0005,...,ff01 (no trailing underscore) -> 6d807ffa2a79 */
  ASSERT_STREQ(ja4_get_fingerprint(p), "t13d1516h2_8daaf6152771_6d807ffa2a79",
               "official JA4.md no-sigalgs hash");
  ASSERT_EQ_INT(ja4_format_raw(p, raw, sizeof(raw), NULL), JA4_OK,
                "no-sigalgs raw");
  ASSERT_STREQ(
      raw,
      "t13d1516h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,"
      "c030,cca8,cca9"
      "_0005,000a,000b,000d,0012,0015,0017,001b,0023,002b,002d,0033,4469,ff01",
      "no-sigalgs JA4_r has no trailing underscore");

  ja4_parsed_free(p);
  buf_free(&ch);
  buf_free(&exts);
}

/* ---- Test 3: Chrome-like ClientHello (ALPS 0x44cd, ECH 0xfe0d, GREASE, Ext
 * Permutation) ---- */

static void test_chrome_like_and_permutation_invariance(void) {
  const uint16_t ciphers[] = {0x4a4a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f,
                              0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
                              0x009c, 0x009d, 0x002f, 0x0035};
  const uint16_t vers[] = {0x6a6a, 0x0304, 0x0303};
  const uint16_t sigs[] = {0x0403, 0x0804, 0x0401, 0x0503,
                           0x0805, 0x0501, 0x0806, 0x0601};
  const uint8_t ech_payload[] = {0x00, 0x00, 0x01, 0x00, 0x01};
  buf_t exts1, exts2, ch1, ch2;
  ja4_parsed_t *p1, *p2;

  /* Order 1 */
  buf_init(&exts1);
  buf_ext(&exts1, 0x0a0a, NULL, 0);
  buf_ext_sni(&exts1, "www.example.com");
  buf_ext(&exts1, 0x0017, NULL, 0);
  buf_ext(&exts1, 0xff01, NULL, 0);
  buf_ext(&exts1, 0x000a, NULL, 0);
  buf_ext(&exts1, 0x000b, NULL, 0);
  buf_ext(&exts1, 0x0023, NULL, 0);
  buf_ext_alpn_str(&exts1, "h2", "http/1.1");
  buf_ext(&exts1, 0x0005, NULL, 0);
  buf_ext_sig_algs(&exts1, sigs, 8);
  buf_ext(&exts1, 0x0012, NULL, 0);
  buf_ext(&exts1, 0x0033, NULL, 0);
  buf_ext(&exts1, 0x002d, NULL, 0);
  buf_ext_supported_versions(&exts1, vers, 3);
  buf_ext(&exts1, 0x001b, NULL, 0);
  buf_ext(&exts1, 0x44cd, NULL, 0); /* ALPS new codepoint */
  buf_ext(&exts1, 0xfe0d, ech_payload, sizeof(ech_payload)); /* ECH */
  buf_ext(&exts1, 0xdada, NULL, 0);

  /* Order 2: permuted extensions (simulating Chrome TLS extension
   * randomization) */
  buf_init(&exts2);
  buf_ext(&exts2, 0x9a9a, NULL, 0);
  buf_ext(&exts2, 0x44cd, NULL, 0);
  buf_ext(&exts2, 0x001b, NULL, 0);
  buf_ext(&exts2, 0xfe0d, ech_payload, sizeof(ech_payload));
  buf_ext_supported_versions(&exts2, vers, 3);
  buf_ext(&exts2, 0x002d, NULL, 0);
  buf_ext(&exts2, 0x0033, NULL, 0);
  buf_ext(&exts2, 0x0012, NULL, 0);
  buf_ext_sig_algs(&exts2, sigs, 8);
  buf_ext(&exts2, 0x0005, NULL, 0);
  buf_ext_alpn_str(&exts2, "h2", "http/1.1");
  buf_ext(&exts2, 0x0023, NULL, 0);
  buf_ext(&exts2, 0x000b, NULL, 0);
  buf_ext(&exts2, 0x000a, NULL, 0);
  buf_ext(&exts2, 0xff01, NULL, 0);
  buf_ext(&exts2, 0x0017, NULL, 0);
  buf_ext_sni(&exts2, "www.example.com");
  buf_ext(&exts2, 0xbaba, NULL, 0);

  build_client_hello(&ch1, 0x0303, ciphers,
                     sizeof(ciphers) / sizeof(ciphers[0]), &exts1, 1);
  build_client_hello(&ch2, 0x0303, ciphers,
                     sizeof(ciphers) / sizeof(ciphers[0]), &exts2, 1);

  p1 = ja4_parse_client_hello(ch1.data, ch1.len, JA4_PROTO_TCP, NULL);
  p2 = ja4_parse_client_hello(ch2.data, ch2.len, JA4_PROTO_TCP, NULL);
  ASSERT_TRUE(p1 != NULL && p2 != NULL, "Chrome CH1 & CH2 parsed");

  /* Standard JA4 must be identical despite randomized extension order */
  ASSERT_STREQ(ja4_get_fingerprint(p1), ja4_get_fingerprint(p2),
               "Chrome extension permutation invariance in JA4");
  /* Verify ALPS 0x44cd and ECH 0xfe0d are both present in JA4_r */
  {
    char raw[512];
    ASSERT_EQ_INT(ja4_format_raw(p1, raw, sizeof(raw), NULL), JA4_OK,
                  "Chrome raw");
    ASSERT_TRUE(strstr(raw, "44cd") != NULL, "ALPS 0x44cd preserved");
    ASSERT_TRUE(strstr(raw, "fe0d") != NULL, "ECH 0xfe0d preserved");
    ASSERT_TRUE(strncmp(raw, "t13d1516h2_", 11) == 0,
                "Chrome ja4_a = t13d1516h2");
  }
  /* JA4_o must differ because extension order changed */
  ASSERT_TRUE(strcmp(ja4_get_fingerprint_o(p1), ja4_get_fingerprint_o(p2)) != 0,
              "Chrome JA4_o reflects original order");

  ja4_parsed_free(p1);
  ja4_parsed_free(p2);
  buf_free(&ch1);
  buf_free(&ch2);
  buf_free(&exts1);
  buf_free(&exts2);
}

/* ---- Test 4: Firefox-like & curl-like & HTTP/3 (QUIC) ---- */

static void test_firefox_curl_and_http3_quic(void) {
  /* Firefox-like */
  const uint16_t ff_ciphers[] = {0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9,
                                 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013,
                                 0xc014, 0x009c, 0x009d, 0x002f, 0x0035};
  const uint16_t vers13[] = {0x0304, 0x0303};
  const uint16_t ff_sigs[] = {0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806,
                              0x0401, 0x0501, 0x0601, 0x0203, 0x0201};
  buf_t exts, ch;
  ja4_parsed_t* p;

  buf_init(&exts);
  buf_ext_sni(&exts, "mozilla.org");
  buf_ext(&exts, 0x0017, NULL, 0);
  buf_ext(&exts, 0xff01, NULL, 0);
  buf_ext(&exts, 0x000a, NULL, 0);
  buf_ext(&exts, 0x000b, NULL, 0);
  buf_ext(&exts, 0x0023, NULL, 0);
  buf_ext_alpn_str(&exts, "h2", "http/1.1");
  buf_ext(&exts, 0x0005, NULL, 0);
  buf_ext(&exts, 0x0022, NULL, 0); /* delegated_credentials */
  buf_ext(&exts, 0x0033, NULL, 0);
  buf_ext_supported_versions(&exts, vers13, 2);
  buf_ext_sig_algs(&exts, ff_sigs, sizeof(ff_sigs) / sizeof(ff_sigs[0]));
  buf_ext(&exts, 0x002d, NULL, 0);
  buf_ext(&exts, 0x001c, NULL, 0);                   /* record_size_limit */
  buf_ext(&exts, 0xfe0d, (const uint8_t*)"\x00", 1); /* ECH */

  build_client_hello(&ch, 0x0303, ff_ciphers,
                     sizeof(ff_ciphers) / sizeof(ff_ciphers[0]), &exts, 1);
  p = ja4_parse_client_hello(ch.data, ch.len, JA4_PROTO_TCP, NULL);
  ASSERT_TRUE(p != NULL, "Firefox parsed");
  ASSERT_TRUE(strncmp(ja4_get_fingerprint(p), "t13d1715h2_", 11) == 0,
              "Firefox ja4_a = t13d1715h2");
  ja4_parsed_free(p);
  buf_free(&ch);
  buf_free(&exts);

  /* curl-like HTTP/1.1 (ALPN http/1.1 -> h1, SCSV 0x00ff included) */
  {
    const uint16_t curl_ciphers[] = {0x1302, 0x1303, 0x1301,
                                     0xc02c, 0xc030, 0x00ff};
    buf_init(&exts);
    buf_ext_sni(&exts, "curl.se");
    buf_ext_alpn_str(&exts, "http/1.1", NULL);
    buf_ext_supported_versions(&exts, vers13, 2);
    buf_ext_sig_algs(&exts, ff_sigs, 4);
    build_client_hello(&ch, 0x0303, curl_ciphers, 6, &exts, 1);
    p = ja4_parse_client_hello(ch.data, ch.len, JA4_PROTO_TCP, NULL);
    ASSERT_TRUE(p != NULL, "curl parsed");
    ASSERT_TRUE(strncmp(ja4_get_fingerprint(p), "t13d0604h1_", 11) == 0,
                "curl HTTP/1.1 ja4_a = t13d0604h1 (includes SCSV 0x00ff)");
    {
      char raw[256];
      ASSERT_EQ_INT(ja4_format_raw(p, raw, sizeof(raw), NULL), JA4_OK,
                    "curl raw");
      ASSERT_TRUE(strstr(raw, "00ff") != NULL, "SCSV 0x00ff preserved");
    }
    ja4_parsed_free(p);
    buf_free(&ch);
    buf_free(&exts);
  }

  /* HTTP/3 (QUIC) with ALPN h3 + QUIC transport_parameters (0x0039) */
  {
    const uint16_t q_ciphers[] = {0x1301, 0x1302, 0x1303};
    const uint16_t q_vers[] = {0x0304};
    buf_init(&exts);
    buf_ext_sni(&exts, "quic.example.com");
    buf_ext_alpn_str(&exts, "h3", NULL);
    buf_ext_supported_versions(&exts, q_vers, 1);
    buf_ext(&exts, 0x0039, NULL, 0); /* quic_transport_parameters */
    buf_ext_sig_algs(&exts, ff_sigs, 3);
    build_client_hello(&ch, 0x0303, q_ciphers, 3, &exts, 1);

    p = ja4_parse_client_hello(ch.data, ch.len, JA4_PROTO_QUIC, NULL);
    ASSERT_TRUE(p != NULL, "HTTP/3 QUIC parsed");
    ASSERT_TRUE(strncmp(ja4_get_fingerprint(p), "q13d0305h3_", 11) == 0,
                "HTTP/3 ja4_a = q13d0305h3");
    ASSERT_TRUE(strncmp(ja4_get_fingerprint_o(p), "q13d0305h3_", 11) == 0,
                "HTTP/3 ja4_o prefix = q13d0305h3");

    /* Test protocol override updates cached ja4 and ja4_o */
    ja4_parsed_set_proto(p, JA4_PROTO_TCP);
    ASSERT_TRUE(strncmp(ja4_get_fingerprint(p), "t13d0305h3_", 11) == 0,
                "proto override to tcp updates cached ja4");
    ASSERT_TRUE(strncmp(ja4_get_fingerprint_o(p), "t13d0305h3_", 11) == 0,
                "proto override to tcp updates cached ja4_o");
    ja4_parsed_set_proto(p, JA4_PROTO_QUIC);
    ASSERT_TRUE(strncmp(ja4_get_fingerprint(p), "q13d0305h3_", 11) == 0,
                "proto override back to quic");

    ja4_parsed_free(p);
    buf_free(&ch);
    buf_free(&exts);
  }
}

/* ---- Test 5: ALPN edge cases (all 8 JA4.md non-alnum examples +
 * single/empty/absent) ---- */

static void check_alpn_case(const uint8_t* val, size_t vlen, int include_ext,
                            const char* expected_alpn2, const char* label) {
  const uint16_t ciphers[] = {0x1301};
  const uint16_t vers[] = {0x0304};
  buf_t exts, ch;
  ja4_parsed_t* p;
  const char* fp;

  buf_init(&exts);
  buf_ext_supported_versions(&exts, vers, 1);
  if (include_ext) {
    buf_ext_alpn_raw(&exts, val, (uint8_t)vlen, NULL);
  }
  build_client_hello(&ch, 0x0303, ciphers, 1, &exts, 1);
  p = ja4_parse_client_hello(ch.data, ch.len, JA4_PROTO_TCP, NULL);
  ASSERT_TRUE(p != NULL, label);
  fp = ja4_get_fingerprint(p);
  ASSERT_TRUE(fp != NULL, label);
  {
    char got[3] = {fp[8], fp[9], '\0'};
    ASSERT_STREQ(got, expected_alpn2, label);
  }
  ja4_parsed_free(p);
  buf_free(&ch);
  buf_free(&exts);
}

static void test_alpn_edge_cases(void) {
  check_alpn_case(NULL, 0, 0, "00", "ALPN absent -> 00");
  check_alpn_case((const uint8_t*)"", 0, 1, "00",
                  "ALPN empty first entry -> 00");
  check_alpn_case((const uint8_t*)"a", 1, 1, "aa",
                  "ALPN single char 'a' -> aa");
  check_alpn_case((const uint8_t*)"h2", 2, 1, "h2", "ALPN h2 -> h2");
  check_alpn_case((const uint8_t*)"http/1.1", 8, 1, "h1",
                  "ALPN http/1.1 -> h1");

  /* Exact 8 examples from FoxIO-LLC/ja4 technical_details/JA4.md */
  {
    const uint8_t c1[] = {0xAB};
    const uint8_t c2[] = {0x20};
    const uint8_t c3[] = {0xAB, 0xCD};
    const uint8_t c4[] = {0x20, 0x61};
    const uint8_t c5[] = {0x30, 0xAB};
    const uint8_t c6[] = {0x61, 0x20};
    const uint8_t c7[] = {0x30, 0x31, 0xAB, 0xCD};
    const uint8_t c8[] = {0x30, 0xAB, 0xCD, 0x31};

    check_alpn_case(c1, sizeof(c1), 1, "ab", "JA4.md ALPN 0xAB -> ab");
    check_alpn_case(c2, sizeof(c2), 1, "20", "JA4.md ALPN 0x20 -> 20");
    check_alpn_case(c3, sizeof(c3), 1, "ad", "JA4.md ALPN 0xAB 0xCD -> ad");
    check_alpn_case(c4, sizeof(c4), 1, "21", "JA4.md ALPN 0x20 0x61 -> 21");
    check_alpn_case(c5, sizeof(c5), 1, "3b", "JA4.md ALPN 0x30 0xAB -> 3b");
    check_alpn_case(c6, sizeof(c6), 1, "60", "JA4.md ALPN 0x61 0x20 -> 60");
    check_alpn_case(c7, sizeof(c7), 1, "3d",
                    "JA4.md ALPN 0x30 0x31 0xAB 0xCD -> 3d");
    check_alpn_case(c8, sizeof(c8), 1, "01",
                    "JA4.md ALPN 0x30 0xAB 0xCD 0x31 -> 01");
  }
}

/* ---- Test 6: SNI edge cases (domain, absent, IPv4, IPv6, SNI+ALPN only) ----
 */

static void test_sni_and_empty_ext_cases(void) {
  const uint16_t ciphers[] = {0x002f};
  buf_t exts, ch;
  ja4_parsed_t* p;

  /* JA4 marks SNI extension presence, even for IP literals. */
  buf_init(&exts);
  buf_ext_sni(&exts, "192.0.2.1");
  build_client_hello(&ch, 0x0303, ciphers, 1, &exts, 1);
  p = ja4_parse_client_hello(ch.data, ch.len, JA4_PROTO_TCP, NULL);
  ASSERT_TRUE(p != NULL, "IPv4 SNI parsed");
  ASSERT_EQ_INT(ja4_get_fingerprint(p)[3], 'd', "IPv4 literal SNI -> 'd'");
  /* Only SNI extension -> ext count is 01, ja4_c is 000000000000, ja4_c_o
   * hashes 0000 */
  {
    char exp_b[13], exp_co[13], exp_fp[64], exp_fpo[64];
    sha256_hex12("002f", exp_b);
    sha256_hex12("0000", exp_co);
    snprintf(exp_fp, sizeof(exp_fp), "t12d010100_%s_000000000000", exp_b);
    snprintf(exp_fpo, sizeof(exp_fpo), "t12d010100_%s_%s", exp_b, exp_co);
    ASSERT_STREQ(ja4_get_fingerprint(p), exp_fp,
                 "SNI-only JA4 has 000000000000 for ja4_c");
    ASSERT_STREQ(ja4_get_fingerprint_o(p), exp_fpo,
                 "SNI-only JA4_o includes 0000");
  }
  ja4_parsed_free(p);
  buf_free(&ch);
  buf_free(&exts);

  /* IPv6 literal (plain and bracketed) in SNI -> 'd' */
  buf_init(&exts);
  buf_ext_sni(&exts, "2001:db8::1");
  build_client_hello(&ch, 0x0303, ciphers, 1, &exts, 1);
  p = ja4_parse_client_hello(ch.data, ch.len, JA4_PROTO_TCP, NULL);
  ASSERT_TRUE(p != NULL && ja4_get_fingerprint(p)[3] == 'd',
              "IPv6 literal SNI -> 'd'");
  ja4_parsed_free(p);
  buf_free(&ch);
  buf_free(&exts);

  buf_init(&exts);
  buf_ext_sni(&exts, "[::1]");
  build_client_hello(&ch, 0x0303, ciphers, 1, &exts, 1);
  p = ja4_parse_client_hello(ch.data, ch.len, JA4_PROTO_TCP, NULL);
  ASSERT_TRUE(p != NULL && ja4_get_fingerprint(p)[3] == 'd',
              "Bracketed IPv6 literal SNI -> 'd'");
  ja4_parsed_free(p);
  buf_free(&ch);
  buf_free(&exts);

  /* An empty SNI extension still indicates SNI presence. */
  buf_init(&exts);
  buf_ext(&exts, 0x0000, NULL, 0);
  build_client_hello(&ch, 0x0303, ciphers, 1, &exts, 1);
  p = ja4_parse_client_hello(ch.data, ch.len, JA4_PROTO_TCP, NULL);
  ASSERT_TRUE(p != NULL && ja4_get_fingerprint(p)[3] == 'd',
              "empty SNI extension -> 'd'");
  ja4_parsed_free(p);
  buf_free(&ch);
  buf_free(&exts);

  /* No extensions field at all (SSL 3.0 / TLS 1.0-1.2 legacy) */
  build_client_hello(&ch, 0x0301, ciphers, 1, NULL, 0);
  p = ja4_parse_client_hello(ch.data, ch.len, JA4_PROTO_TCP, NULL);
  ASSERT_TRUE(p != NULL, "no-extensions legacy TLS 1.0 parsed");
  {
    char exp_b[13], exp_fp[64], raw[128];
    sha256_hex12("002f", exp_b);
    snprintf(exp_fp, sizeof(exp_fp), "t10i010000_%s_000000000000", exp_b);
    ASSERT_STREQ(ja4_get_fingerprint(p), exp_fp, "TLS 1.0 no extensions JA4");
    ASSERT_STREQ(ja4_get_fingerprint_o(p), exp_fp,
                 "TLS 1.0 no extensions JA4_o");
    ASSERT_EQ_INT(ja4_format_raw(p, raw, sizeof(raw), NULL), JA4_OK,
                  "no-ext raw");
    ASSERT_STREQ(raw, "t10i010000_002f_", "no-ext JA4_r");
  }
  ja4_parsed_free(p);
  buf_free(&ch);

  /* Only GREASE ciphers + empty extensions block (extensions_len == 0) */
  {
    const uint16_t grease_only[] = {0x0a0a, 0x1a1a};
    buf_init(&exts);
    build_client_hello(&ch, 0x0300, grease_only, 2, &exts, 1);
    p = ja4_parse_client_hello(ch.data, ch.len, JA4_PROTO_TCP, NULL);
    ASSERT_TRUE(p != NULL, "GREASE-only ciphers + empty exts parsed");
    ASSERT_STREQ(ja4_get_fingerprint(p), "ts3i000000_000000000000_000000000000",
                 "SSL 3.0 zero ciphers & zero extensions");
    ASSERT_STREQ(ja4_get_fingerprint_o(p),
                 "ts3i000000_000000000000_000000000000",
                 "SSL 3.0 zero ciphers & zero extensions JA4_o");
    ja4_parsed_free(p);
    buf_free(&ch);
    buf_free(&exts);
  }

  /* Version mapping check: 0x0302 -> 11, 0x0002 -> s2, unknown 0x0399 -> 00 */
  {
    const struct {
      uint16_t ver;
      const char* code;
    } vcases[] = {{0x0304, "13"}, {0x0303, "12"}, {0x0302, "11"},
                  {0x0301, "10"}, {0x0300, "s3"}, {0x0002, "s2"},
                  {0x0399, "00"}};
    size_t i;
    for (i = 0; i < sizeof(vcases) / sizeof(vcases[0]); i++) {
      char got[3];
      build_client_hello(&ch, vcases[i].ver, ciphers, 1, NULL, 0);
      p = ja4_parse_client_hello(ch.data, ch.len, JA4_PROTO_TCP, NULL);
      ASSERT_TRUE(p != NULL, "version case parsed");
      got[0] = ja4_get_fingerprint(p)[1];
      got[1] = ja4_get_fingerprint(p)[2];
      got[2] = '\0';
      ASSERT_STREQ(got, vcases[i].code, "version code match");
      ja4_parsed_free(p);
      buf_free(&ch);
    }
  }

  /* supported_versions with GREASE + draft 0x7f1c + 0x0304 -> "13";
   * supported_versions with only GREASE -> fallback to legacy_version "12" */
  {
    const uint16_t sv1[] = {0x0a0a, 0x7f1c, 0x0304, 0x0303};
    const uint16_t sv2[] = {0x0a0a, 0x1a1a};
    const uint16_t sv3[] = {0x7f1c};

    buf_init(&exts);
    buf_ext_supported_versions(&exts, sv1, 4);
    build_client_hello(&ch, 0x0303, ciphers, 1, &exts, 1);
    p = ja4_parse_client_hello(ch.data, ch.len, JA4_PROTO_TCP, NULL);
    ASSERT_TRUE(p != NULL && strncmp(ja4_get_fingerprint(p), "t13", 3) == 0,
                "supported_versions ignores draft unknown when 0x0304 present");
    ja4_parsed_free(p);
    buf_free(&ch);
    buf_free(&exts);

    buf_init(&exts);
    buf_ext_supported_versions(&exts, sv2, 2);
    build_client_hello(&ch, 0x0303, ciphers, 1, &exts, 1);
    p = ja4_parse_client_hello(ch.data, ch.len, JA4_PROTO_TCP, NULL);
    ASSERT_TRUE(p != NULL && strncmp(ja4_get_fingerprint(p), "t12", 3) == 0,
                "supported_versions GREASE-only falls back to legacy_version");
    ja4_parsed_free(p);
    buf_free(&ch);
    buf_free(&exts);

    buf_init(&exts);
    buf_ext_supported_versions(&exts, sv3, 1);
    build_client_hello(&ch, 0x0303, ciphers, 1, &exts, 1);
    p = ja4_parse_client_hello(ch.data, ch.len, JA4_PROTO_TCP, NULL);
    ASSERT_TRUE(p != NULL && strncmp(ja4_get_fingerprint(p), "t00", 3) == 0,
                "supported_versions unknown-only -> 00");
    ja4_parsed_free(p);
    buf_free(&ch);
    buf_free(&exts);
  }
}

/* ---- Test 7: > 99 cap AND > 256 heap-fallback path under ASan/UBSan ---- */

static void test_over_99_cap_and_large_lists(void) {
  uint16_t ciphers[300];
  buf_t exts, ch;
  ja4_parsed_t* p;
  size_t i, raw_sz, w = 0;
  char* raw = NULL;
  char* raw_o = NULL;

  for (i = 0; i < 300; i++) {
    /* Guaranteed non-GREASE values: 0x0100 + i (high byte 0x01..0x02, low byte
     * varies; skip 0x0a0a..0xfafa automatically since high byte is 0x01..0x02)
     */
    ciphers[i] =
        (uint16_t)(0x0100 + (299 - i)); /* reverse order to test sorting */
  }

  buf_init(&exts);
  buf_ext_sni(&exts, "large.example.com");
  buf_ext_alpn_str(&exts, "h2", NULL);
  for (i = 0; i < 280; i++) {
    uint16_t etype = (uint16_t)(0x0200 + (279 - i));
    buf_ext(&exts, etype, NULL, 0);
  }
  build_client_hello(&ch, 0x0303, ciphers, 300, &exts, 1);

  p = ja4_parse_client_hello(ch.data, ch.len, JA4_PROTO_TCP, NULL);
  ASSERT_TRUE(p != NULL, "300 ciphers / 282 exts parsed");
  ASSERT_TRUE(strncmp(ja4_get_fingerprint(p), "t12d9999h2_", 11) == 0,
              ">99 ciphers and >99 extensions capped to 9999");
  ASSERT_TRUE(ja4_get_fingerprint_o(p) != NULL, "large JA4_o computed");

  raw_sz = ja4_raw_len(p) + 1;
  raw = (char*)malloc(raw_sz);
  ASSERT_TRUE(raw != NULL, "alloc raw");
  ASSERT_EQ_INT(ja4_format_raw(p, raw, raw_sz, &w), JA4_OK,
                "large JA4_r formatted");
  ASSERT_EQ_INT(w, raw_sz - 1, "large JA4_r exact length");
  /* First sorted cipher must be 0100, last must be 022b */
  ASSERT_TRUE(strstr(raw, "t12d9999h2_0100,0101,") == raw,
              "large JA4_r sorted ascending");

  raw_sz = ja4_raw_o_len(p) + 1;
  raw_o = (char*)malloc(raw_sz);
  ASSERT_TRUE(raw_o != NULL, "alloc raw_o");
  ASSERT_EQ_INT(ja4_format_raw_o(p, raw_o, raw_sz, &w), JA4_OK,
                "large JA4_ro formatted");
  ASSERT_EQ_INT(w, raw_sz - 1, "large JA4_ro exact length");
  ASSERT_TRUE(strstr(raw_o, "t12d9999h2_022b,022a,") == raw_o,
              "large JA4_ro original order");

  free(raw);
  free(raw_o);
  ja4_parsed_free(p);
  buf_free(&ch);
  buf_free(&exts);
}

/* ---- Test 8: Malformed, truncated, and adversarial ClientHello inputs ---- */

static void test_malformed_and_truncated(void) {
  const uint16_t ciphers[] = {0x1301, 0x1302};
  const uint16_t vers[] = {0x0304};
  const uint16_t sigs[] = {0x0403, 0x0804};
  buf_t exts, ch;
  ja4_status_t st;
  ja4_parsed_t* p;
  size_t cut;

  /* NULL / short / wrong handshake type */
  p = ja4_parse_client_hello(NULL, 0, JA4_PROTO_TCP, &st);
  ASSERT_TRUE(p == NULL && st == JA4_ERR_INVALID_ARG, "NULL buf rejected");

  {
    uint8_t tiny[3] = {0x01, 0x00, 0x00};
    p = ja4_parse_client_hello(tiny, 3, JA4_PROTO_TCP, &st);
    ASSERT_TRUE(p == NULL && st == JA4_ERR_TRUNCATED, "len < 4 rejected");
  }

  {
    uint8_t sh[8] = {0x02, 0x00, 0x00, 0x04, 0, 0, 0, 0};
    p = ja4_parse_client_hello(sh, sizeof(sh), JA4_PROTO_TCP, &st);
    ASSERT_TRUE(p == NULL && st == JA4_ERR_NOT_CLIENT_HELLO,
                "ServerHello rejected");
  }

  /* Build a valid rich ClientHello, then test EVERY truncation offset 0..len-1
   */
  buf_init(&exts);
  buf_ext_sni(&exts, "fuzz.example.com");
  buf_ext_alpn_str(&exts, "h2", "http/1.1");
  buf_ext_supported_versions(&exts, vers, 1);
  buf_ext_sig_algs(&exts, sigs, 2);
  build_client_hello(&ch, 0x0303, ciphers, 2, &exts, 1);

  for (cut = 0; cut < ch.len; cut++) {
    /* 1) Raw truncation without updating handshake length */
    p = ja4_parse_client_hello(ch.data, cut, JA4_PROTO_TCP, &st);
    ASSERT_TRUE(p == NULL && st != JA4_OK, "raw truncation must fail safely");

    /* 2) Truncation WITH adjusted 3-byte handshake length (tests inner bounds!)
     */
    if (cut >= 4) {
      uint8_t* copy = (uint8_t*)malloc(cut);
      size_t blen = cut - 4;
      memcpy(copy, ch.data, cut);
      copy[1] = (uint8_t)((blen >> 16) & 0xff);
      copy[2] = (uint8_t)((blen >> 8) & 0xff);
      copy[3] = (uint8_t)(blen & 0xff);
      p = ja4_parse_client_hello(copy, cut, JA4_PROTO_TCP, &st);
      /* Only exact valid boundary is right before extensions_len (i.e. no
       * extensions) */
      if (p != NULL) {
        ASSERT_TRUE(ja4_get_fingerprint(p) != NULL,
                    "valid prefix without exts");
        ja4_parsed_free(p);
      }
      free(copy);
    }
  }

  /* Trailing extra byte beyond declared handshake length */
  {
    uint8_t* extra = (uint8_t*)malloc(ch.len + 1);
    memcpy(extra, ch.data, ch.len);
    extra[ch.len] = 0x00;
    p = ja4_parse_client_hello(extra, ch.len + 1, JA4_PROTO_TCP, &st);
    ASSERT_TRUE(p == NULL && st == JA4_ERR_MALFORMED, "trailing byte rejected");
    free(extra);
  }

  /* Odd cipher_suites_len */
  {
    uint8_t bad[4 + 2 + 32 + 1 + 2 + 3 + 1 + 1];
    size_t blen = sizeof(bad) - 4;
    memset(bad, 0, sizeof(bad));
    bad[0] = 0x01;
    bad[1] = 0;
    bad[2] = 0;
    bad[3] = (uint8_t)blen;
    bad[4] = 0x03;
    bad[5] = 0x03;
    bad[39] = 0x00;
    bad[40] = 0x03; /* odd cipher_suites_len = 3 */
    p = ja4_parse_client_hello(bad, sizeof(bad), JA4_PROTO_TCP, &st);
    ASSERT_TRUE(p == NULL && st == JA4_ERR_MALFORMED,
                "odd cipher_suites_len rejected");
  }

  /* Malformed inner lengths in SNI, ALPN, supported_versions, sig_algs */
  {
    const uint8_t bad_sni[] = {0x00, 0x05, 0x00,
                               0x00, 0x04, 'a'}; /* declares 4B name, only 1B */
    buf_t be, bch;
    buf_init(&be);
    buf_ext(&be, 0x0000, bad_sni, sizeof(bad_sni));
    build_client_hello(&bch, 0x0303, ciphers, 2, &be, 1);
    p = ja4_parse_client_hello(bch.data, bch.len, JA4_PROTO_TCP, &st);
    ASSERT_TRUE(p == NULL && st == JA4_ERR_MALFORMED, "malformed SNI rejected");
    buf_free(&bch);
    buf_free(&be);
  }
  {
    const uint8_t bad_alpn[] = {0x00, 0x02, 0x05,
                                'h'}; /* proto len 5 > remaining 1 */
    buf_t be, bch;
    buf_init(&be);
    buf_ext(&be, 0x0010, bad_alpn, sizeof(bad_alpn));
    build_client_hello(&bch, 0x0303, ciphers, 2, &be, 1);
    p = ja4_parse_client_hello(bch.data, bch.len, JA4_PROTO_TCP, &st);
    ASSERT_TRUE(p == NULL && st == JA4_ERR_MALFORMED,
                "malformed ALPN rejected");
    buf_free(&bch);
    buf_free(&be);
  }
  {
    const uint8_t bad_sv[] = {0x03, 0x03, 0x04, 0x03}; /* odd list_len 3 */
    buf_t be, bch;
    buf_init(&be);
    buf_ext(&be, 0x002b, bad_sv, sizeof(bad_sv));
    build_client_hello(&bch, 0x0303, ciphers, 2, &be, 1);
    p = ja4_parse_client_hello(bch.data, bch.len, JA4_PROTO_TCP, &st);
    ASSERT_TRUE(p == NULL && st == JA4_ERR_MALFORMED,
                "odd supported_versions rejected");
    buf_free(&bch);
    buf_free(&be);
  }
  {
    const uint8_t bad_sa[] = {0x00, 0x03, 0x04, 0x03,
                              0x08}; /* odd list_len 3 */
    buf_t be, bch;
    buf_init(&be);
    buf_ext(&be, 0x000d, bad_sa, sizeof(bad_sa));
    build_client_hello(&bch, 0x0303, ciphers, 2, &be, 1);
    p = ja4_parse_client_hello(bch.data, bch.len, JA4_PROTO_TCP, &st);
    ASSERT_TRUE(p == NULL && st == JA4_ERR_MALFORMED, "odd sig_algs rejected");
    buf_free(&bch);
    buf_free(&be);
  }

  /* Duplicate sig_algs extension (defensive check: Pass 1/Pass 2 stay in sync)
   */
  {
    buf_t de, dch;
    buf_init(&de);
    buf_ext_sig_algs(&de, sigs, 2);
    buf_ext_sig_algs(&de, sigs, 1);
    build_client_hello(&dch, 0x0303, ciphers, 2, &de, 1);
    p = ja4_parse_client_hello(dch.data, dch.len, JA4_PROTO_TCP, &st);
    ASSERT_TRUE(p != NULL && ja4_get_fingerprint(p) != NULL,
                "duplicate sig_algs handled safely");
    ja4_parsed_free(p);
    buf_free(&dch);
    buf_free(&de);
  }

  buf_free(&ch);
  buf_free(&exts);
}

/* ---- Test 9: GREASE helper exhaustive check ---- */

static void test_grease_exhaustive(void) {
  uint32_t v;
  int grease_count = 0;

  for (v = 0; v <= 0xffffU; v++) {
    int is_g = ja4_is_grease((uint16_t)v);
    int expected = ((v & 0x0fU) == 0x0aU) && ((v >> 8) == (v & 0xffU));
    ASSERT_EQ_INT(is_g, expected, "GREASE match");
    grease_count += is_g;
  }
  ASSERT_EQ_INT(grease_count, 16, "exactly 16 GREASE values in uint16_t");
}

int main(void) {
  test_official_ja4_md_vector();
  test_official_ja4_md_no_sigalgs();
  test_chrome_like_and_permutation_invariance();
  test_firefox_curl_and_http3_quic();
  test_alpn_edge_cases();
  test_sni_and_empty_ext_cases();
  test_over_99_cap_and_large_lists();
  test_malformed_and_truncated();
  test_grease_exhaustive();

  printf("JA4 parser unit tests: %d assertions passed, %d failed\n", g_pass,
         g_fail);
  return g_fail == 0 ? 0 : 1;
}
