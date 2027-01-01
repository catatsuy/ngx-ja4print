// SPDX-License-Identifier: MIT
//
// Minimal OpenSSL QUIC + HTTP/3 (+ optional ECH) client for E2E verification.

#include <arpa/inet.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#ifdef SSL_OP_ECH_GREASE
#include <openssl/ech.h>
#endif

static void usage(const char* prog) {
  fprintf(
      stderr,
      "Usage: %s <host_ip> <port> <sni> [ech_b64] [outer_sni] [no_outer_sni]\n",
      prog);
  exit(2);
}

int main(int argc, char** argv) {
  if (argc < 4) {
    usage(argv[0]);
  }

  const char* ip = argv[1];
  int port = atoi(argv[2]);
  const char* sni = argv[3];
  const char* ech_b64 =
      (argc >= 5 && argv[4][0] != '\0' && strcmp(argv[4], "-") != 0) ? argv[4]
                                                                     : NULL;
  const char* outer_sni =
      (argc >= 6 && argv[5][0] != '\0' && strcmp(argv[5], "-") != 0) ? argv[5]
                                                                     : NULL;
  int no_outer_sni = (argc >= 7) ? atoi(argv[6]) : 0;

  SSL_CTX* ctx = SSL_CTX_new(OSSL_QUIC_client_method());
  if (ctx == NULL) {
    ERR_print_errors_fp(stderr);
    return 1;
  }

  SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);

  static const unsigned char kAlpn[] = {2, 'h', '3'};
  if (SSL_CTX_set_alpn_protos(ctx, kAlpn, sizeof(kAlpn)) != 0) {
    fprintf(stderr, "SSL_CTX_set_alpn_protos failed\n");
    SSL_CTX_free(ctx);
    return 1;
  }

  SSL* ssl = SSL_new(ctx);
  if (ssl == NULL) {
    ERR_print_errors_fp(stderr);
    SSL_CTX_free(ctx);
    return 1;
  }

  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) {
    perror("socket");
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return 1;
  }

  struct sockaddr_in sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_port = htons((uint16_t)port);
  inet_pton(AF_INET, ip, &sa.sin_addr);

  if (connect(fd, (struct sockaddr*)&sa, sizeof(sa)) != 0) {
    perror("connect");
    close(fd);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return 1;
  }

  BIO* bio = BIO_new_dgram(fd, BIO_CLOSE);
  BIO_ADDR* peer = BIO_ADDR_new();
  BIO_ADDR_rawmake(peer, AF_INET, &sa.sin_addr, sizeof(sa.sin_addr),
                   sa.sin_port);
  SSL_set1_initial_peer_addr(ssl, peer);
  BIO_ADDR_free(peer);
  SSL_set_bio(ssl, bio, bio);

#ifdef SSL_OP_ECH_GREASE
  if (ech_b64 != NULL) {
    if (SSL_set1_ech_config_list(ssl, (const unsigned char*)ech_b64,
                                 strlen(ech_b64)) != 1) {
      ERR_print_errors_fp(stderr);
      SSL_free(ssl);
      SSL_CTX_free(ctx);
      return 1;
    }
    if (SSL_ech_set1_server_names(ssl, sni, outer_sni, no_outer_sni) != 1) {
      ERR_print_errors_fp(stderr);
      SSL_free(ssl);
      SSL_CTX_free(ctx);
      return 1;
    }
  } else
#endif
  {
    (void)ech_b64;
    (void)outer_sni;
    (void)no_outer_sni;
    SSL_set_tlsext_host_name(ssl, sni);
  }

  if (SSL_connect(ssl) != 1) {
    fprintf(stderr, "SSL_connect (QUIC) failed\n");
    ERR_print_errors_fp(stderr);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return 1;
  }

  // Open HTTP/3 control stream (uni, type 0x00) and send empty SETTINGS.
  SSL* ctrl = SSL_new_stream(ssl, SSL_STREAM_FLAG_UNI);
  if (ctrl == NULL) {
    ERR_print_errors_fp(stderr);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return 1;
  }
  unsigned char ctrl_data[] = {0x00, 0x04, 0x00};
  size_t written = 0;
  SSL_write_ex(ctrl, ctrl_data, sizeof(ctrl_data), &written);

  // Open HTTP/3 request stream (bidi).
  SSL* req = SSL_new_stream(ssl, 0);
  if (req == NULL) {
    ERR_print_errors_fp(stderr);
    SSL_free(ctrl);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return 1;
  }

  // Build QPACK header block: RIC=0, DB=0, GET https / :authority=sni.
  unsigned char hblock[300];
  size_t hlen = 0;
  size_t sni_len = strlen(sni);
  hblock[hlen++] = 0x00;
  hblock[hlen++] = 0x00;
  hblock[hlen++] = 0xd1;
  hblock[hlen++] = 0xd7;
  hblock[hlen++] = 0xc1;
  hblock[hlen++] = 0x50;
  hblock[hlen++] = (unsigned char)(sni_len & 0x7f);
  memcpy(hblock + hlen, sni, sni_len);
  hlen += sni_len;

  unsigned char frame[320];
  size_t flen = 0;
  frame[flen++] = 0x01;  // HEADERS frame type.
  if (hlen < 64) {
    frame[flen++] = (unsigned char)hlen;
  } else {
    frame[flen++] = (unsigned char)(0x40 | ((hlen >> 8) & 0x3f));
    frame[flen++] = (unsigned char)(hlen & 0xff);
  }
  memcpy(frame + flen, hblock, hlen);
  flen += hlen;

  SSL_write_ex(req, frame, flen, &written);
  SSL_stream_conclude(req, 0);

  unsigned char resp[4096];
  size_t nread = 0;
  size_t total = 0;
  while (SSL_read_ex(req, resp + total, sizeof(resp) - 1 - total, &nread) ==
             1 &&
         nread > 0) {
    total += nread;
    if (total >= sizeof(resp) - 1) {
      break;
    }
  }
  resp[total] = '\0';

  for (size_t i = 0; i < total; i++) {
    if ((resp[i] >= 0x20 && resp[i] <= 0x7e) || resp[i] == '\n') {
      putchar(resp[i]);
    }
  }
  putchar('\n');

  SSL_free(req);
  SSL_free(ctrl);
  SSL_shutdown(ssl);
  SSL_free(ssl);
  SSL_CTX_free(ctx);
  return 0;
}
