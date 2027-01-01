// SPDX-License-Identifier: MIT
//
// Clean-room TLS ClientHello parser and JA4 fingerprint calculator.
// Independent of nginx; depends only on standard C library, POSIX inet_pton,
// and OpenSSL EVP SHA-256.

#include "ja4_parser.h"

#include <arpa/inet.h>
#include <openssl/evp.h>
#include <stdlib.h>
#include <string.h>

static const uint8_t kTlsHandshakeClientHello = 0x01U;
static const uint16_t kTlsExtServerName = 0x0000U;
static const uint16_t kTlsExtSigAlgs = 0x000dU;
static const uint16_t kTlsExtAlpn = 0x0010U;
static const uint16_t kTlsExtSupportedVersions = 0x002bU;

#define JA4_STACK_LIST_CAP 256U
#define JA4_STACK_STR_CAP 2048U

struct ja4_parsed {
  char ja4_a[JA4_A_LEN + 1U];
  char ja4[JA4_BUF_SIZE];
  char ja4_o[JA4_BUF_SIZE];
  uint8_t has_ja4;
  uint8_t has_ja4_o;

  uint16_t n_ciphers;
  uint16_t n_exts_all;
  uint16_t n_exts_sorted;
  uint16_t n_sigalgs;

  uint16_t* ciphers;
  uint16_t* exts_all;
  uint16_t* sigalgs;
};

static const char kHexLower[16] = "0123456789abcdef";

static inline uint16_t read_u16_be(const uint8_t* p) {
  return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint32_t read_u24_be(const uint8_t* p) {
  return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | (uint32_t)p[2];
}

int ja4_is_grease(uint16_t val) {
  return ((val & 0x0f0fU) == 0x0a0aU) && ((val >> 8) == (val & 0xffU));
}

static int is_ascii_alnum(uint8_t c) {
  return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
         (c >= 'a' && c <= 'z');
}

static int version_rank(uint16_t v, const char** code_out) {
  switch (v) {
    case 0x0304U:
      *code_out = "13";
      return 6;
    case 0x0303U:
      *code_out = "12";
      return 5;
    case 0x0302U:
      *code_out = "11";
      return 4;
    case 0x0301U:
      *code_out = "10";
      return 3;
    case 0x0300U:
      *code_out = "s3";
      return 2;
    case 0x0002U:
      *code_out = "s2";
      return 1;
    case 0xfefcU:
      *code_out = "d3";
      return 9;
    case 0xfefdU:
      *code_out = "d2";
      return 8;
    case 0xfeffU:
      *code_out = "d1";
      return 7;
    default:
      *code_out = "00";
      return 0;
  }
}

static int is_ip_literal(const uint8_t* name, size_t name_len) {
  if (name_len == 0 || name_len > 64) {
    return 0;
  }

  const uint8_t* start = name;
  size_t len = name_len;
  if (len >= 2 && start[0] == '[' && start[len - 1] == ']') {
    start++;
    len -= 2;
    if (len == 0) {
      return 0;
    }
  }

  char tmp[65];
  memcpy(tmp, start, len);
  tmp[len] = '\0';

  struct in_addr v4;
  if (inet_pton(AF_INET, tmp, &v4) == 1) {
    return 1;
  }

  struct in6_addr v6;
  if (inet_pton(AF_INET6, tmp, &v6) == 1) {
    return 1;
  }

  return 0;
}

static int is_valid_hostname_bytes(const uint8_t* name, size_t name_len) {
  if (name_len == 0) {
    return 0;
  }
  for (size_t i = 0; i < name_len; i++) {
    if (name[i] <= 0x20U || name[i] >= 0x7fU) {
      return 0;
    }
  }
  return 1;
}

static ja4_status_t parse_ext_sni(const uint8_t* ep, size_t elen,
                                  int* has_domain_out) {
  if (elen == 0) {
    return JA4_OK;
  }
  if (elen < 2) {
    return JA4_ERR_MALFORMED;
  }

  uint16_t list_len = read_u16_be(ep);
  if ((size_t)list_len + 2U != elen) {
    return JA4_ERR_MALFORMED;
  }

  size_t pos = 2;
  while (pos < elen) {
    if (pos + 3U > elen) {
      return JA4_ERR_MALFORMED;
    }
    uint8_t name_type = ep[pos];
    uint16_t name_len = read_u16_be(ep + pos + 1U);
    pos += 3U;

    if (pos + (size_t)name_len > elen) {
      return JA4_ERR_MALFORMED;
    }

    if (name_type == 0x00U && name_len > 0U) {
      if (is_valid_hostname_bytes(ep + pos, name_len) &&
          !is_ip_literal(ep + pos, name_len)) {
        *has_domain_out = 1;
      }
    }

    pos += (size_t)name_len;
  }

  return JA4_OK;
}

static ja4_status_t parse_ext_alpn(const uint8_t* ep, size_t elen,
                                   char alpn_out[2], int* alpn_set) {
  if (elen == 0) {
    return JA4_OK;
  }
  if (elen < 2) {
    return JA4_ERR_MALFORMED;
  }

  uint16_t list_len = read_u16_be(ep);
  if ((size_t)list_len + 2U != elen) {
    return JA4_ERR_MALFORMED;
  }

  size_t pos = 2;
  int first_entry = 1;
  while (pos < elen) {
    uint8_t plen = ep[pos++];
    if (pos + (size_t)plen > elen) {
      return JA4_ERR_MALFORMED;
    }

    if (first_entry && !(*alpn_set)) {
      first_entry = 0;
      *alpn_set = 1;
      if (plen == 0) {
        alpn_out[0] = '0';
        alpn_out[1] = '0';
      } else {
        uint8_t first = ep[pos];
        uint8_t last = ep[pos + (size_t)plen - 1U];
        if (is_ascii_alnum(first) && is_ascii_alnum(last)) {
          alpn_out[0] = (char)first;
          alpn_out[1] = (char)last;
        } else {
          alpn_out[0] = kHexLower[first >> 4];
          alpn_out[1] = kHexLower[last & 0x0fU];
        }
      }
    }

    pos += (size_t)plen;
  }

  return JA4_OK;
}

static ja4_status_t parse_ext_supported_versions(const uint8_t* ep, size_t elen,
                                                 int* sv_seen_non_grease,
                                                 int* best_rank,
                                                 const char** best_code) {
  if (elen < 1) {
    return JA4_ERR_MALFORMED;
  }

  uint8_t list_len = ep[0];
  if ((size_t)list_len + 1U != elen || (list_len & 1U) != 0U) {
    return JA4_ERR_MALFORMED;
  }

  for (size_t pos = 1; pos < elen; pos += 2U) {
    uint16_t ver = read_u16_be(ep + pos);
    if (ja4_is_grease(ver)) {
      continue;
    }

    *sv_seen_non_grease = 1;
    const char* code = NULL;
    int rank = version_rank(ver, &code);
    if (rank > *best_rank) {
      *best_rank = rank;
      *best_code = code;
    }
  }

  return JA4_OK;
}

static ja4_status_t parse_ext_sig_algs_count(const uint8_t* ep, size_t elen,
                                             uint16_t* count_out) {
  if (elen < 2) {
    return JA4_ERR_MALFORMED;
  }

  uint16_t list_len = read_u16_be(ep);
  if ((size_t)list_len + 2U != elen || (list_len & 1U) != 0U) {
    return JA4_ERR_MALFORMED;
  }

  uint16_t count = 0;
  for (size_t pos = 2; pos < elen; pos += 2U) {
    uint16_t alg = read_u16_be(ep + pos);
    if (!ja4_is_grease(alg)) {
      count++;
    }
  }

  *count_out = count;
  return JA4_OK;
}

static void write_hex_u16(char* dst, uint16_t val) {
  dst[0] = kHexLower[(val >> 12) & 0x0fU];
  dst[1] = kHexLower[(val >> 8) & 0x0fU];
  dst[2] = kHexLower[(val >> 4) & 0x0fU];
  dst[3] = kHexLower[val & 0x0fU];
}

static size_t format_u16_csv(char* dst, const uint16_t* vals, size_t count) {
  char* p = dst;
  for (size_t i = 0; i < count; i++) {
    if (i > 0) {
      *p++ = ',';
    }
    write_hex_u16(p, vals[i]);
    p += 4;
  }
  return (size_t)(p - dst);
}

static int cmp_u16_asc(const void* a, const void* b) {
  uint16_t va = *(const uint16_t*)a;
  uint16_t vb = *(const uint16_t*)b;
  return (va > vb) - (va < vb);
}

static int sha256_trunc12(const char* data, size_t len,
                          char out[JA4_HASH_PART_LEN]) {
  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned int dlen = 0;
  if (EVP_Digest(data, len, digest, &dlen, EVP_sha256(), NULL) != 1 ||
      dlen < 6U) {
    return 0;
  }

  for (size_t i = 0; i < 6U; i++) {
    out[i * 2U] = kHexLower[digest[i] >> 4];
    out[i * 2U + 1U] = kHexLower[digest[i] & 0x0fU];
  }
  return 1;
}

static char normalize_proto(ja4_proto_t proto) {
  switch (proto) {
    case JA4_PROTO_QUIC:
      return 'q';
    case JA4_PROTO_DTLS:
      return 'd';
    case JA4_PROTO_TCP:
    default:
      return 't';
  }
}

ja4_parsed_t* ja4_parse_client_hello(const uint8_t* buf, size_t len,
                                     ja4_proto_t proto,
                                     ja4_status_t* status_out) {
  ja4_status_t st = JA4_OK;
  ja4_parsed_t* parsed = NULL;

  if (buf == NULL) {
    st = JA4_ERR_INVALID_ARG;
    goto fail;
  }
  if (len < 4U) {
    st = JA4_ERR_TRUNCATED;
    goto fail;
  }
  if (buf[0] != kTlsHandshakeClientHello) {
    st = JA4_ERR_NOT_CLIENT_HELLO;
    goto fail;
  }

  uint32_t body_len = read_u24_be(buf + 1U);
  if ((size_t)body_len > len - 4U) {
    st = JA4_ERR_TRUNCATED;
    goto fail;
  }
  if ((size_t)body_len != len - 4U) {
    st = JA4_ERR_MALFORMED;
    goto fail;
  }

  size_t pos = 4U;
  const size_t end = len;

  // legacy_version (2) + random (32) + session_id_len (1).
  if (pos + 2U + 32U + 1U > end) {
    st = JA4_ERR_TRUNCATED;
    goto fail;
  }
  uint16_t legacy_ver = read_u16_be(buf + pos);
  pos += 2U + 32U;

  uint8_t sid_len = buf[pos++];
  if (pos + (size_t)sid_len > end) {
    st = JA4_ERR_TRUNCATED;
    goto fail;
  }
  pos += (size_t)sid_len;

  // cipher_suites.
  if (pos + 2U > end) {
    st = JA4_ERR_TRUNCATED;
    goto fail;
  }
  uint16_t cs_len = read_u16_be(buf + pos);
  pos += 2U;
  if ((cs_len & 1U) != 0U) {
    st = JA4_ERR_MALFORMED;
    goto fail;
  }
  if (pos + (size_t)cs_len > end) {
    st = JA4_ERR_TRUNCATED;
    goto fail;
  }
  const size_t cs_start = pos;
  uint16_t n_ciphers = 0;
  for (size_t idx = 0; idx < (size_t)cs_len; idx += 2U) {
    if (!ja4_is_grease(read_u16_be(buf + cs_start + idx))) {
      n_ciphers++;
    }
  }
  pos += (size_t)cs_len;

  // compression_methods.
  if (pos + 1U > end) {
    st = JA4_ERR_TRUNCATED;
    goto fail;
  }
  uint8_t comp_len = buf[pos++];
  if (pos + (size_t)comp_len > end) {
    st = JA4_ERR_TRUNCATED;
    goto fail;
  }
  pos += (size_t)comp_len;

  // extensions (optional in SSL 3.0 / TLS 1.0-1.2).
  int has_exts = 0;
  size_t exts_start = 0;
  size_t exts_end = 0;
  uint16_t n_exts_all = 0;
  uint16_t n_exts_sorted = 0;
  uint16_t n_sigalgs = 0;
  int has_domain_sni = 0;
  int alpn_set = 0;
  char alpn_chars[2] = {'0', '0'};
  int sv_seen_non_grease = 0;
  int sv_best_rank = 0;
  const char* sv_best_code = "00";
  int sigalgs_seen = 0;
  size_t sigalgs_ext_pos = 0;
  size_t sigalgs_ext_len = 0;

  if (pos < end) {
    if (pos + 2U > end) {
      st = JA4_ERR_TRUNCATED;
      goto fail;
    }
    uint16_t exts_len = read_u16_be(buf + pos);
    pos += 2U;
    if (pos + (size_t)exts_len > end) {
      st = JA4_ERR_TRUNCATED;
      goto fail;
    }
    if (pos + (size_t)exts_len != end) {
      st = JA4_ERR_MALFORMED;
      goto fail;
    }

    has_exts = 1;
    exts_start = pos;
    exts_end = pos + (size_t)exts_len;

    // Pass 1: validate every extension and extract metadata and counts.
    while (pos < exts_end) {
      if (pos + 4U > exts_end) {
        st = JA4_ERR_TRUNCATED;
        goto fail;
      }
      uint16_t etype = read_u16_be(buf + pos);
      uint16_t elen = read_u16_be(buf + pos + 2U);
      pos += 4U;

      if (pos + (size_t)elen > exts_end) {
        st = JA4_ERR_TRUNCATED;
        goto fail;
      }
      const uint8_t* ep = buf + pos;

      if (!ja4_is_grease(etype)) {
        n_exts_all++;
        if (etype != kTlsExtServerName && etype != kTlsExtAlpn) {
          n_exts_sorted++;
        }

        if (etype == kTlsExtServerName) {
          st = parse_ext_sni(ep, elen, &has_domain_sni);
          if (st != JA4_OK) {
            goto fail;
          }
        } else if (etype == kTlsExtAlpn) {
          st = parse_ext_alpn(ep, elen, alpn_chars, &alpn_set);
          if (st != JA4_OK) {
            goto fail;
          }
        } else if (etype == kTlsExtSupportedVersions) {
          st = parse_ext_supported_versions(ep, elen, &sv_seen_non_grease,
                                            &sv_best_rank, &sv_best_code);
          if (st != JA4_OK) {
            goto fail;
          }
        } else if (etype == kTlsExtSigAlgs && !sigalgs_seen) {
          sigalgs_seen = 1;
          sigalgs_ext_pos = pos;
          sigalgs_ext_len = elen;
          st = parse_ext_sig_algs_count(ep, elen, &n_sigalgs);
          if (st != JA4_OK) {
            goto fail;
          }
        }
      }

      pos += (size_t)elen;
    }
  }

  const char* ver_code = "00";
  if (sv_seen_non_grease) {
    ver_code = (sv_best_rank > 0) ? sv_best_code : "00";
  } else {
    (void)version_rank(legacy_ver, &ver_code);
  }

  // Single contiguous allocation for struct + all uint16 arrays.
  size_t total_u16 = (size_t)n_ciphers + (size_t)n_exts_all + (size_t)n_sigalgs;
  if (total_u16 > (SIZE_MAX - sizeof(ja4_parsed_t)) / sizeof(uint16_t)) {
    st = JA4_ERR_NOMEM;
    goto fail;
  }
  size_t alloc_size = sizeof(ja4_parsed_t) + total_u16 * sizeof(uint16_t);
  parsed = (ja4_parsed_t*)calloc(1U, alloc_size);
  if (parsed == NULL) {
    st = JA4_ERR_NOMEM;
    goto fail;
  }

  parsed->n_ciphers = n_ciphers;
  parsed->n_exts_all = n_exts_all;
  parsed->n_exts_sorted = n_exts_sorted;
  parsed->n_sigalgs = n_sigalgs;

  uint16_t* arr = (uint16_t*)(parsed + 1);
  parsed->ciphers = arr;
  parsed->exts_all = arr + n_ciphers;
  parsed->sigalgs = parsed->exts_all + n_exts_all;

  // Pass 2: populate arrays.
  size_t out_i = 0;
  for (size_t idx = 0; idx < (size_t)cs_len; idx += 2U) {
    uint16_t cs = read_u16_be(buf + cs_start + idx);
    if (!ja4_is_grease(cs)) {
      parsed->ciphers[out_i++] = cs;
    }
  }

  if (has_exts) {
    out_i = 0;
    pos = exts_start;
    while (pos < exts_end) {
      uint16_t etype = read_u16_be(buf + pos);
      uint16_t elen = read_u16_be(buf + pos + 2U);
      pos += 4U;
      if (!ja4_is_grease(etype)) {
        parsed->exts_all[out_i++] = etype;
      }
      pos += (size_t)elen;
    }
  }

  if (sigalgs_seen && n_sigalgs > 0U) {
    const uint8_t* ep = buf + sigalgs_ext_pos;
    out_i = 0;
    for (size_t idx = 2U; idx < sigalgs_ext_len; idx += 2U) {
      uint16_t alg = read_u16_be(ep + idx);
      if (!ja4_is_grease(alg)) {
        parsed->sigalgs[out_i++] = alg;
      }
    }
  }

  // Assemble ja4_a (10 chars + NUL).
  uint16_t capped_ciphers = n_ciphers > 99U ? 99U : n_ciphers;
  uint16_t capped_exts = n_exts_all > 99U ? 99U : n_exts_all;

  parsed->ja4_a[0] = normalize_proto(proto);
  parsed->ja4_a[1] = ver_code[0];
  parsed->ja4_a[2] = ver_code[1];
  parsed->ja4_a[3] = has_domain_sni ? 'd' : 'i';
  parsed->ja4_a[4] = (char)('0' + (capped_ciphers / 10U));
  parsed->ja4_a[5] = (char)('0' + (capped_ciphers % 10U));
  parsed->ja4_a[6] = (char)('0' + (capped_exts / 10U));
  parsed->ja4_a[7] = (char)('0' + (capped_exts % 10U));
  parsed->ja4_a[8] = alpn_chars[0];
  parsed->ja4_a[9] = alpn_chars[1];
  parsed->ja4_a[10] = '\0';

  if (status_out != NULL) {
    *status_out = JA4_OK;
  }
  return parsed;

fail:
  free(parsed);
  if (status_out != NULL) {
    *status_out = st;
  }
  return NULL;
}

void ja4_parsed_free(ja4_parsed_t* parsed) {
  free(parsed);
}

void ja4_parsed_set_proto(ja4_parsed_t* parsed, ja4_proto_t proto) {
  if (parsed == NULL) {
    return;
  }

  char p = normalize_proto(proto);
  parsed->ja4_a[0] = p;
  if (parsed->has_ja4) {
    parsed->ja4[0] = p;
  }
  if (parsed->has_ja4_o) {
    parsed->ja4_o[0] = p;
  }
}

static size_t csv_len(size_t count) {
  return (count > 0U) ? (count * 5U - 1U) : 0U;
}

size_t ja4_raw_len(const ja4_parsed_t* parsed) {
  if (parsed == NULL) {
    return 0U;
  }

  // ja4_a (10) + '_' + sorted_ciphers + '_' + sorted_exts [+ '_' + sigalgs].
  size_t len = JA4_A_LEN + 1U + csv_len(parsed->n_ciphers) + 1U +
               csv_len(parsed->n_exts_sorted);
  if (parsed->n_exts_sorted > 0U && parsed->n_sigalgs > 0U) {
    len += 1U + csv_len(parsed->n_sigalgs);
  }
  return len;
}

size_t ja4_raw_o_len(const ja4_parsed_t* parsed) {
  if (parsed == NULL) {
    return 0U;
  }

  // ja4_a (10) + '_' + orig_ciphers + '_' + orig_exts [+ '_' + sigalgs].
  size_t len = JA4_A_LEN + 1U + csv_len(parsed->n_ciphers) + 1U +
               csv_len(parsed->n_exts_all);
  if (parsed->n_exts_all > 0U && parsed->n_sigalgs > 0U) {
    len += 1U + csv_len(parsed->n_sigalgs);
  }
  return len;
}

static int build_sorted_ciphers(const ja4_parsed_t* parsed, uint16_t* stack_buf,
                                uint16_t** out_ptr, int* heap_out) {
  *heap_out = 0;
  if (parsed->n_ciphers == 0U) {
    *out_ptr = NULL;
    return 1;
  }

  uint16_t* buf = stack_buf;
  if (parsed->n_ciphers > JA4_STACK_LIST_CAP) {
    buf = (uint16_t*)malloc((size_t)parsed->n_ciphers * sizeof(uint16_t));
    if (buf == NULL) {
      return 0;
    }
    *heap_out = 1;
  }

  memcpy(buf, parsed->ciphers, (size_t)parsed->n_ciphers * sizeof(uint16_t));
  qsort(buf, parsed->n_ciphers, sizeof(uint16_t), cmp_u16_asc);
  *out_ptr = buf;
  return 1;
}

static int build_sorted_exts(const ja4_parsed_t* parsed, uint16_t* stack_buf,
                             uint16_t** out_ptr, int* heap_out) {
  *heap_out = 0;
  if (parsed->n_exts_sorted == 0U) {
    *out_ptr = NULL;
    return 1;
  }

  uint16_t* buf = stack_buf;
  if (parsed->n_exts_sorted > JA4_STACK_LIST_CAP) {
    buf = (uint16_t*)malloc((size_t)parsed->n_exts_sorted * sizeof(uint16_t));
    if (buf == NULL) {
      return 0;
    }
    *heap_out = 1;
  }

  size_t j = 0;
  for (size_t i = 0; i < parsed->n_exts_all; i++) {
    uint16_t e = parsed->exts_all[i];
    if (e != kTlsExtServerName && e != kTlsExtAlpn) {
      buf[j++] = e;
    }
  }
  qsort(buf, parsed->n_exts_sorted, sizeof(uint16_t), cmp_u16_asc);
  *out_ptr = buf;
  return 1;
}

ja4_status_t ja4_format_raw(const ja4_parsed_t* parsed, char* buf,
                            size_t buf_size, size_t* written_out) {
  if (parsed == NULL) {
    return JA4_ERR_INVALID_ARG;
  }

  size_t needed = ja4_raw_len(parsed);
  if (buf == NULL || buf_size < needed + 1U) {
    if (written_out != NULL) {
      *written_out = needed;
    }
    return JA4_ERR_BUF_TOO_SMALL;
  }

  uint16_t cs_stack[JA4_STACK_LIST_CAP];
  uint16_t ex_stack[JA4_STACK_LIST_CAP];
  uint16_t* cs_sorted = NULL;
  uint16_t* ex_sorted = NULL;
  int cs_heap = 0;
  int ex_heap = 0;

  if (!build_sorted_ciphers(parsed, cs_stack, &cs_sorted, &cs_heap)) {
    return JA4_ERR_NOMEM;
  }
  if (!build_sorted_exts(parsed, ex_stack, &ex_sorted, &ex_heap)) {
    if (cs_heap) {
      free(cs_sorted);
    }
    return JA4_ERR_NOMEM;
  }

  char* p = buf;
  memcpy(p, parsed->ja4_a, JA4_A_LEN);
  p += JA4_A_LEN;
  *p++ = '_';
  p += format_u16_csv(p, cs_sorted, parsed->n_ciphers);
  *p++ = '_';
  p += format_u16_csv(p, ex_sorted, parsed->n_exts_sorted);
  if (parsed->n_exts_sorted > 0U && parsed->n_sigalgs > 0U) {
    *p++ = '_';
    p += format_u16_csv(p, parsed->sigalgs, parsed->n_sigalgs);
  }
  *p = '\0';

  if (cs_heap) {
    free(cs_sorted);
  }
  if (ex_heap) {
    free(ex_sorted);
  }

  if (written_out != NULL) {
    *written_out = (size_t)(p - buf);
  }
  return JA4_OK;
}

ja4_status_t ja4_format_raw_o(const ja4_parsed_t* parsed, char* buf,
                              size_t buf_size, size_t* written_out) {
  if (parsed == NULL) {
    return JA4_ERR_INVALID_ARG;
  }

  size_t needed = ja4_raw_o_len(parsed);
  if (buf == NULL || buf_size < needed + 1U) {
    if (written_out != NULL) {
      *written_out = needed;
    }
    return JA4_ERR_BUF_TOO_SMALL;
  }

  char* p = buf;
  memcpy(p, parsed->ja4_a, JA4_A_LEN);
  p += JA4_A_LEN;
  *p++ = '_';
  p += format_u16_csv(p, parsed->ciphers, parsed->n_ciphers);
  *p++ = '_';
  p += format_u16_csv(p, parsed->exts_all, parsed->n_exts_all);
  if (parsed->n_exts_all > 0U && parsed->n_sigalgs > 0U) {
    *p++ = '_';
    p += format_u16_csv(p, parsed->sigalgs, parsed->n_sigalgs);
  }
  *p = '\0';

  if (written_out != NULL) {
    *written_out = (size_t)(p - buf);
  }
  return JA4_OK;
}

static int hash_u16_section(const uint16_t* first_list, size_t first_count,
                            const uint16_t* second_list, size_t second_count,
                            char hash_out[JA4_HASH_PART_LEN]) {
  if (first_count == 0U) {
    memset(hash_out, '0', JA4_HASH_PART_LEN);
    return 1;
  }

  size_t needed = csv_len(first_count);
  if (second_count > 0U) {
    needed += 1U + csv_len(second_count);
  }

  char stack_str[JA4_STACK_STR_CAP];
  char* str = stack_str;
  int on_heap = 0;
  if (needed > sizeof(stack_str)) {
    str = (char*)malloc(needed);
    if (str == NULL) {
      return 0;
    }
    on_heap = 1;
  }

  char* p = str;
  p += format_u16_csv(p, first_list, first_count);
  if (second_count > 0U) {
    *p++ = '_';
    p += format_u16_csv(p, second_list, second_count);
  }

  int ok = sha256_trunc12(str, (size_t)(p - str), hash_out);
  if (on_heap) {
    free(str);
  }
  return ok;
}

const char* ja4_get_fingerprint(ja4_parsed_t* parsed) {
  if (parsed == NULL) {
    return NULL;
  }
  if (parsed->has_ja4) {
    return parsed->ja4;
  }

  uint16_t cs_stack[JA4_STACK_LIST_CAP];
  uint16_t ex_stack[JA4_STACK_LIST_CAP];
  uint16_t* cs_sorted = NULL;
  uint16_t* ex_sorted = NULL;
  int cs_heap = 0;
  int ex_heap = 0;
  int ok = 0;

  if (!build_sorted_ciphers(parsed, cs_stack, &cs_sorted, &cs_heap)) {
    return NULL;
  }
  if (!build_sorted_exts(parsed, ex_stack, &ex_sorted, &ex_heap)) {
    goto cleanup;
  }

  char hash_b[JA4_HASH_PART_LEN];
  char hash_c[JA4_HASH_PART_LEN];
  if (!hash_u16_section(cs_sorted, parsed->n_ciphers, NULL, 0U, hash_b)) {
    goto cleanup;
  }
  if (!hash_u16_section(ex_sorted, parsed->n_exts_sorted, parsed->sigalgs,
                        parsed->n_sigalgs, hash_c)) {
    goto cleanup;
  }

  memcpy(parsed->ja4, parsed->ja4_a, JA4_A_LEN);
  parsed->ja4[10] = '_';
  memcpy(parsed->ja4 + 11U, hash_b, JA4_HASH_PART_LEN);
  parsed->ja4[23] = '_';
  memcpy(parsed->ja4 + 24U, hash_c, JA4_HASH_PART_LEN);
  parsed->ja4[36] = '\0';
  parsed->has_ja4 = 1;
  ok = 1;

cleanup:
  if (cs_heap) {
    free(cs_sorted);
  }
  if (ex_heap) {
    free(ex_sorted);
  }
  return ok ? parsed->ja4 : NULL;
}

const char* ja4_get_fingerprint_o(ja4_parsed_t* parsed) {
  if (parsed == NULL) {
    return NULL;
  }
  if (parsed->has_ja4_o) {
    return parsed->ja4_o;
  }

  char hash_b[JA4_HASH_PART_LEN];
  char hash_c[JA4_HASH_PART_LEN];
  if (!hash_u16_section(parsed->ciphers, parsed->n_ciphers, NULL, 0U, hash_b)) {
    return NULL;
  }
  if (!hash_u16_section(parsed->exts_all, parsed->n_exts_all, parsed->sigalgs,
                        parsed->n_sigalgs, hash_c)) {
    return NULL;
  }

  memcpy(parsed->ja4_o, parsed->ja4_a, JA4_A_LEN);
  parsed->ja4_o[10] = '_';
  memcpy(parsed->ja4_o + 11U, hash_b, JA4_HASH_PART_LEN);
  parsed->ja4_o[23] = '_';
  memcpy(parsed->ja4_o + 24U, hash_c, JA4_HASH_PART_LEN);
  parsed->ja4_o[36] = '\0';
  parsed->has_ja4_o = 1;
  return parsed->ja4_o;
}
