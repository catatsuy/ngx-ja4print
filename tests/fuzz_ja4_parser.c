// SPDX-License-Identifier: MIT
//
// libFuzzer entry point for the raw ClientHello parser and all JA4 formats.

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "../src/ja4_parser.h"

static void check_raw(ja4_parsed_t* parsed, int original) {
  size_t len = original ? ja4_raw_o_len(parsed) : ja4_raw_len(parsed);
  char* buf = malloc(len + 1U);
  if (buf == NULL) {
    return;
  }

  size_t written = 0;
  ja4_status_t st;
  if (original) {
    st = ja4_format_raw_o(parsed, buf, len + 1U, &written);
  } else {
    st = ja4_format_raw(parsed, buf, len + 1U, &written);
  }
  if (st == JA4_OK) {
    assert(written == len);
    assert(strlen(buf) == len);
    assert(buf[0] == 'q');
  }

  free(buf);
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  ja4_parsed_t* parsed =
      ja4_parse_client_hello(data, size, JA4_PROTO_TCP, NULL);
  if (parsed == NULL) {
    return 0;
  }

  const char* fp = ja4_get_fingerprint(parsed);
  const char* fp_o = ja4_get_fingerprint_o(parsed);
  if (fp != NULL) {
    assert(strlen(fp) == JA4_FINGERPRINT_LEN);
    assert(fp[0] == 't');
  }
  if (fp_o != NULL) {
    assert(strlen(fp_o) == JA4_FINGERPRINT_LEN);
    assert(fp_o[0] == 't');
  }

  // QUIC detection can update the transport marker after hashing.
  ja4_parsed_set_proto(parsed, JA4_PROTO_QUIC);
  if (fp != NULL) {
    assert(fp[0] == 'q');
    assert(ja4_get_fingerprint(parsed) == fp);
  }
  if (fp_o != NULL) {
    assert(fp_o[0] == 'q');
    assert(ja4_get_fingerprint_o(parsed) == fp_o);
  }

  check_raw(parsed, 0);
  check_raw(parsed, 1);
  ja4_parsed_free(parsed);
  return 0;
}
