// SPDX-License-Identifier: MIT
//
// Minimal OpenSSL TLS 1.3 PSK session resumption client for E2E verification.

#include <arpa/inet.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static SSL_SESSION* g_saved_sess = NULL;

static int new_session_cb(SSL* ssl, SSL_SESSION* sess) {
  (void)ssl;
  if (g_saved_sess == NULL) {
    g_saved_sess = sess;
    return 1;
  }
  return 0;
}

static int do_request(SSL_CTX* ctx, const char* ip, int port, const char* sni,
                      SSL_SESSION* resume_sess, const char* label) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    perror("socket");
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
    return 1;
  }

  SSL* ssl = SSL_new(ctx);
  SSL_set_fd(ssl, fd);
  SSL_set_tlsext_host_name(ssl, sni);
  if (resume_sess != NULL) {
    SSL_set_session(ssl, resume_sess);
  }

  if (SSL_connect(ssl) != 1) {
    ERR_print_errors_fp(stderr);
    SSL_free(ssl);
    close(fd);
    return 1;
  }

  char req[256];
  int rlen = snprintf(
      req, sizeof(req),
      "GET /%s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", label, sni);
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
  return 0;
}

int main(int argc, char** argv) {
  if (argc < 4) {
    fprintf(stderr, "Usage: %s <ip> <port> <sni>\n", argv[0]);
    return 2;
  }

  const char* ip = argv[1];
  int port = atoi(argv[2]);
  const char* sni = argv[3];

  SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
  if (ctx == NULL) {
    ERR_print_errors_fp(stderr);
    return 1;
  }
  SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
  SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
  SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT);
  SSL_CTX_sess_set_new_cb(ctx, new_session_cb);

  static const unsigned char kAlpn[] = {8,   'h', 't', 't', 'p',
                                        '/', '1', '.', '1'};
  SSL_CTX_set_alpn_protos(ctx, kAlpn, sizeof(kAlpn));

  if (do_request(ctx, ip, port, sni, NULL, "full") != 0) {
    SSL_CTX_free(ctx);
    return 1;
  }
  if (g_saved_sess == NULL) {
    fprintf(stderr, "ERROR: no TLS 1.3 session ticket received\n");
    SSL_CTX_free(ctx);
    return 1;
  }
  if (do_request(ctx, ip, port, sni, g_saved_sess, "resumed") != 0) {
    SSL_SESSION_free(g_saved_sess);
    SSL_CTX_free(ctx);
    return 1;
  }

  SSL_SESSION_free(g_saved_sess);
  SSL_CTX_free(ctx);
  return 0;
}
