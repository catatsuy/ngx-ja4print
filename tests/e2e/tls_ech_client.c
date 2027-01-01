// SPDX-License-Identifier: MIT
//
// Minimal OpenSSL TLS (+ ECH) client for E2E verification.

#include <arpa/inet.h>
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

int main(int argc, char** argv) {
  if (argc < 4) {
    fprintf(
        stderr,
        "Usage: %s <ip> <port> <sni> [ech_b64] [outer_sni] [no_outer_sni]\n",
        argv[0]);
    return 2;
  }

  const char* ip = argv[1];
  int port = atoi(argv[2]);
  const char* sni = argv[3];
  const char* ech_b64 =
      (argc >= 5 && strcmp(argv[4], "-") != 0) ? argv[4] : NULL;
  const char* outer_sni =
      (argc >= 6 && strcmp(argv[5], "-") != 0) ? argv[5] : NULL;
  int no_outer_sni = (argc >= 7) ? atoi(argv[6]) : 0;

  SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
  if (ctx == NULL) {
    ERR_print_errors_fp(stderr);
    return 1;
  }
  SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);

  static const unsigned char kAlpn[] = {8,   'h', 't', 't', 'p',
                                        '/', '1', '.', '1'};
  SSL_CTX_set_alpn_protos(ctx, kAlpn, sizeof(kAlpn));

  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    perror("socket");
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
    SSL_CTX_free(ctx);
    return 1;
  }

  SSL* ssl = SSL_new(ctx);
  SSL_set_fd(ssl, fd);

#ifdef SSL_OP_ECH_GREASE
  if (ech_b64 != NULL && strcmp(ech_b64, "GREASE") == 0) {
    SSL_set_options(ssl, SSL_OP_ECH_GREASE);
    SSL_set_tlsext_host_name(ssl, sni);
  } else if (ech_b64 != NULL) {
    if (SSL_set1_ech_config_list(ssl, (const unsigned char*)ech_b64,
                                 strlen(ech_b64)) != 1) {
      ERR_print_errors_fp(stderr);
      SSL_free(ssl);
      close(fd);
      SSL_CTX_free(ctx);
      return 1;
    }
    if (SSL_ech_set1_server_names(ssl, sni, outer_sni, no_outer_sni) != 1) {
      ERR_print_errors_fp(stderr);
      SSL_free(ssl);
      close(fd);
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
    ERR_print_errors_fp(stderr);
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return 1;
  }

  char req[512];
  int rlen = snprintf(
      req, sizeof(req),
      "GET /ech HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", sni);
  SSL_write(ssl, req, rlen);

  char resp[4096];
  int n;
  while ((n = SSL_read(ssl, resp, sizeof(resp) - 1)) > 0) {
    resp[n] = '\0';
    fputs(resp, stdout);
  }

  SSL_shutdown(ssl);
  SSL_free(ssl);
  close(fd);
  SSL_CTX_free(ctx);
  return 0;
}
