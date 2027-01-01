// SPDX-License-Identifier: MIT
//
// Clean-room TLS ClientHello parser and JA4 fingerprint calculator conforming
// to the JA4 technical specification.

#ifndef NGX_JA4PRINT_SRC_JA4_PARSER_H_
#define NGX_JA4PRINT_SRC_JA4_PARSER_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Fixed output lengths (excluding NUL terminator).
#define JA4_A_LEN 10U
#define JA4_HASH_PART_LEN 12U
#define JA4_FINGERPRINT_LEN 36U
#define JA4_BUF_SIZE 37U

typedef enum {
  JA4_PROTO_TCP = 't',
  JA4_PROTO_QUIC = 'q',
  JA4_PROTO_DTLS = 'd'
} ja4_proto_t;

typedef enum {
  JA4_OK = 0,
  JA4_ERR_INVALID_ARG = -1,
  JA4_ERR_TRUNCATED = -2,
  JA4_ERR_MALFORMED = -3,
  JA4_ERR_NOT_CLIENT_HELLO = -4,
  JA4_ERR_NOMEM = -5,
  JA4_ERR_CRYPTO = -6,
  JA4_ERR_BUF_TOO_SMALL = -7
} ja4_status_t;

typedef struct ja4_parsed ja4_parsed_t;

// Parses a raw TLS ClientHello handshake message starting at the 4-byte TLS
// Handshake header (HandshakeType 0x01 + 3-byte big-endian payload length).
//
// Returns a heap-allocated ja4_parsed_t on success (free with
// ja4_parsed_free()). On failure returns NULL and stores the error code in
// *status_out when non-NULL.
ja4_parsed_t* ja4_parse_client_hello(const uint8_t* buf, size_t len,
                                     ja4_proto_t proto,
                                     ja4_status_t* status_out);

void ja4_parsed_free(ja4_parsed_t* parsed);

// Updates the transport protocol marker ('t', 'q', or 'd') after parsing.
void ja4_parsed_set_proto(ja4_parsed_t* parsed, ja4_proto_t proto);

// Returns a NUL-terminated 36-character JA4 (sorted, hashed) or JA4_o
// (original order, hashed). Computed lazily and cached inside `parsed`.
// Returns NULL on error.
const char* ja4_get_fingerprint(ja4_parsed_t* parsed);
const char* ja4_get_fingerprint_o(ja4_parsed_t* parsed);

// Returns the exact character length (excluding NUL terminator) of JA4_r
// (sorted, raw) or JA4_ro (original order, raw).
size_t ja4_raw_len(const ja4_parsed_t* parsed);
size_t ja4_raw_o_len(const ja4_parsed_t* parsed);

// Formats JA4_r (sorted, raw) or JA4_ro (original order, raw) into `buf`.
// `buf_size` must be at least ja4_raw_len(parsed) + 1 (or ja4_raw_o_len + 1).
// If `written_out` is non-NULL, stores the written length excluding NUL.
ja4_status_t ja4_format_raw(const ja4_parsed_t* parsed, char* buf,
                            size_t buf_size, size_t* written_out);
ja4_status_t ja4_format_raw_o(const ja4_parsed_t* parsed, char* buf,
                              size_t buf_size, size_t* written_out);

// Returns 1 if `val` is a TLS GREASE value (RFC 8701), 0 otherwise.
int ja4_is_grease(uint16_t val);

#ifdef __cplusplus
}
#endif

#endif  // NGX_JA4PRINT_SRC_JA4_PARSER_H_
