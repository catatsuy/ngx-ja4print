// SPDX-License-Identifier: MIT
//
// Patchless nginx HTTP module that captures raw TLS ClientHello messages via
// OpenSSL's SSL_CTX_set_msg_callback() and exposes JA4 fingerprints as nginx
// variables ($ssl_ja4print, $ssl_ja4print_r, $ssl_ja4print_o,
// $ssl_ja4print_ro).

// clang-format off
#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#if (NGX_HTTP_SSL)
#include <ngx_http_ssl_module.h>
#include <openssl/ssl.h>
#endif
// clang-format on

#include "ja4_parser.h"

typedef struct {
  ngx_flag_t enable;
} ngx_http_ssl_ja4print_srv_conf_t;

typedef enum {
  NGX_JA4PRINT_VAR_STANDARD = 0,
  NGX_JA4PRINT_VAR_RAW = 1,
  NGX_JA4PRINT_VAR_ORIGINAL = 2,
  NGX_JA4PRINT_VAR_RAW_ORIGINAL = 3
} ngx_http_ssl_ja4print_var_kind_t;

static ngx_int_t ngx_http_ssl_ja4print_add_variables(ngx_conf_t* cf);
static ngx_int_t ngx_http_ssl_ja4print_postconfiguration(ngx_conf_t* cf);
static void* ngx_http_ssl_ja4print_create_srv_conf(ngx_conf_t* cf);
static char* ngx_http_ssl_ja4print_merge_srv_conf(ngx_conf_t* cf, void* parent,
                                                  void* child);
static ngx_int_t ngx_http_ssl_ja4print_variable(ngx_http_request_t* r,
                                                ngx_http_variable_value_t* v,
                                                uintptr_t data);

#if (NGX_HTTP_SSL)
// Reuse the index across reloads while this module remains loaded.
// Do not register an OpenSSL ex_data callback: it would outlive dlclose().
static int ngx_http_ssl_ja4print_ex_index = -1;

static void ngx_http_ssl_ja4print_cleanup(void* data) {
  ja4_parsed_free(data);
}

static void ngx_http_ssl_ja4print_msg_callback(int write_p, int version,
                                               int content_type,
                                               const void* buf, size_t len,
                                               SSL* ssl, void* arg) {
  if (write_p != 0 || content_type != SSL3_RT_HANDSHAKE || buf == NULL ||
      len < 4U) {
    return;
  }

  const uint8_t* p = (const uint8_t*)buf;
  if (p[0] != SSL3_MT_CLIENT_HELLO) {
    return;
  }

  // Always detach after the first ClientHello so subsequent handshake messages,
  // HelloRetryRequest retries, and application records incur zero overhead.
  // In ECH shared-mode, OpenSSL invokes msg_callback only for the wire Outer
  // ClientHello, so detaching here also preserves the initial wire ClientHello.
  SSL_set_msg_callback(ssl, NULL);

  if (SSL_get_ex_data(ssl, ngx_http_ssl_ja4print_ex_index) != NULL) {
    return;
  }

  ngx_connection_t* c = ngx_ssl_get_connection(ssl);
  if (c == NULL || c->pool == NULL) {
    return;
  }

  ja4_proto_t proto = JA4_PROTO_TCP;
  if (c->type == SOCK_DGRAM) {
    proto = JA4_PROTO_QUIC;
  }

  ja4_status_t st = JA4_OK;
  ja4_parsed_t* parsed = ja4_parse_client_hello(p, len, proto, &st);
  if (parsed == NULL) {
    ngx_log_debug1(NGX_LOG_DEBUG_HTTP, c->log, 0,
                   "ssl_ja4print: failed to parse ClientHello (status=%d)",
                   (int)st);
    return;
  }

  // The connection pool owns the parsed data. OpenSSL's ex_data stores only
  // the pointer; a process-global free callback would become dangling if
  // nginx unloads the dynamic module during a configuration reload.
  ngx_pool_cleanup_t* cln = ngx_pool_cleanup_add(c->pool, 0);
  if (cln == NULL ||
      SSL_set_ex_data(ssl, ngx_http_ssl_ja4print_ex_index, parsed) == 0) {
    ja4_parsed_free(parsed);
    return;
  }
  cln->handler = ngx_http_ssl_ja4print_cleanup;
  cln->data = parsed;
}

static void ngx_http_ssl_ja4print_attach_ctx(ngx_http_ssl_srv_conf_t* sscf) {
  if (sscf == NULL || sscf->ssl.ctx == NULL) {
    return;
  }
  SSL_CTX_set_msg_callback(sscf->ssl.ctx, ngx_http_ssl_ja4print_msg_callback);
}
#endif  // NGX_HTTP_SSL

static ngx_command_t ngx_http_ssl_ja4print_commands[] = {
    {ngx_string("ssl_ja4print"),
     NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_CONF_FLAG,
     ngx_conf_set_flag_slot, NGX_HTTP_SRV_CONF_OFFSET,
     offsetof(ngx_http_ssl_ja4print_srv_conf_t, enable), NULL},
    ngx_null_command};

static ngx_http_variable_t ngx_http_ssl_ja4print_vars[] = {
    {ngx_string("ssl_ja4print"), NULL, ngx_http_ssl_ja4print_variable,
     (uintptr_t)NGX_JA4PRINT_VAR_STANDARD, NGX_HTTP_VAR_CHANGEABLE, 0},
    {ngx_string("ssl_ja4print_r"), NULL, ngx_http_ssl_ja4print_variable,
     (uintptr_t)NGX_JA4PRINT_VAR_RAW, NGX_HTTP_VAR_CHANGEABLE, 0},
    {ngx_string("ssl_ja4print_o"), NULL, ngx_http_ssl_ja4print_variable,
     (uintptr_t)NGX_JA4PRINT_VAR_ORIGINAL, NGX_HTTP_VAR_CHANGEABLE, 0},
    {ngx_string("ssl_ja4print_ro"), NULL, ngx_http_ssl_ja4print_variable,
     (uintptr_t)NGX_JA4PRINT_VAR_RAW_ORIGINAL, NGX_HTTP_VAR_CHANGEABLE, 0},
    ngx_http_null_variable};

static ngx_http_module_t ngx_http_ssl_ja4print_module_ctx = {
    ngx_http_ssl_ja4print_add_variables,      // preconfiguration
    ngx_http_ssl_ja4print_postconfiguration,  // postconfiguration
    NULL,                                     // create main configuration
    NULL,                                     // init main configuration
    ngx_http_ssl_ja4print_create_srv_conf,    // create server configuration
    ngx_http_ssl_ja4print_merge_srv_conf,     // merge server configuration
    NULL,                                     // create location configuration
    NULL                                      // merge location configuration
};

ngx_module_t ngx_http_ssl_ja4print_module = {
    NGX_MODULE_V1,
    &ngx_http_ssl_ja4print_module_ctx,  // module context
    ngx_http_ssl_ja4print_commands,     // module directives
    NGX_HTTP_MODULE,                    // module type
    NULL,                               // init master
    NULL,                               // init module
    NULL,                               // init process
    NULL,                               // init thread
    NULL,                               // exit thread
    NULL,                               // exit process
    NULL,                               // exit master
    NGX_MODULE_V1_PADDING};

static void* ngx_http_ssl_ja4print_create_srv_conf(ngx_conf_t* cf) {
  ngx_http_ssl_ja4print_srv_conf_t* conf =
      ngx_pcalloc(cf->pool, sizeof(ngx_http_ssl_ja4print_srv_conf_t));
  if (conf == NULL) {
    return NULL;
  }
  conf->enable = NGX_CONF_UNSET;
  return conf;
}

static char* ngx_http_ssl_ja4print_merge_srv_conf(ngx_conf_t* cf, void* parent,
                                                  void* child) {
  ngx_http_ssl_ja4print_srv_conf_t* prev = parent;
  ngx_http_ssl_ja4print_srv_conf_t* conf = child;
  ngx_conf_merge_value(conf->enable, prev->enable, 0);
  return NGX_CONF_OK;
}

static ngx_int_t ngx_http_ssl_ja4print_add_variables(ngx_conf_t* cf) {
  for (ngx_http_variable_t* v = ngx_http_ssl_ja4print_vars; v->name.len; v++) {
    ngx_http_variable_t* var = ngx_http_add_variable(cf, &v->name, v->flags);
    if (var == NULL) {
      return NGX_ERROR;
    }
    var->get_handler = v->get_handler;
    var->data = v->data;
  }
  return NGX_OK;
}

static int ngx_http_ssl_ja4print_is_var(const ngx_str_t* name) {
  for (ngx_http_variable_t* v = ngx_http_ssl_ja4print_vars; v->name.len; v++) {
    if (name->len == v->name.len &&
        ngx_strncmp(name->data, v->name.data, name->len) == 0) {
      return 1;
    }
  }
  return 0;
}

static ngx_int_t ngx_http_ssl_ja4print_postconfiguration(ngx_conf_t* cf) {
  ngx_http_core_main_conf_t* cmcf =
      ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);
  if (cmcf == NULL) {
    return NGX_OK;
  }

  int any_enabled = 0;
  ngx_http_core_srv_conf_t** cscfp = cmcf->servers.elts;
  for (ngx_uint_t s = 0; s < cmcf->servers.nelts; s++) {
    ngx_http_ssl_ja4print_srv_conf_t* jscf =
        cscfp[s]->ctx->srv_conf[ngx_http_ssl_ja4print_module.ctx_index];
    if (jscf != NULL && jscf->enable) {
      any_enabled = 1;
      break;
    }
  }

  if (!any_enabled) {
    ngx_http_variable_t* vars = cmcf->variables.elts;
    for (ngx_uint_t i = 0; i < cmcf->variables.nelts; i++) {
      if (ngx_http_ssl_ja4print_is_var(&vars[i].name)) {
        ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                      "ssl_ja4print: \"$%V\" variable is used, but "
                      "\"ssl_ja4print on;\" is not enabled",
                      &vars[i].name);
        return NGX_ERROR;
      }
    }
    return NGX_OK;
  }

#if (NGX_HTTP_SSL)
  if (ngx_http_ssl_ja4print_ex_index == -1) {
    ngx_http_ssl_ja4print_ex_index =
        SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
    if (ngx_http_ssl_ja4print_ex_index == -1) {
      ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                    "ssl_ja4print: SSL_get_ex_new_index() failed");
      return NGX_ERROR;
    }
  }

  // When multiple virtual hosts share a listening address via SNI or ECH,
  // OpenSSL creates the SSL connection from the address's default_server
  // SSL_CTX before SNI/ECH selects the target server block. Attach the
  // callback to default_server whenever any server on that address enables
  // ssl_ja4print, while still honoring each server's own ssl_ja4print setting
  // on variable evaluation.
  if (cmcf->ports != NULL) {
    ngx_http_conf_port_t* port = cmcf->ports->elts;
    for (ngx_uint_t p = 0; p < cmcf->ports->nelts; p++) {
      ngx_http_conf_addr_t* addr = port[p].addrs.elts;
      for (ngx_uint_t a = 0; a < port[p].addrs.nelts; a++) {
        if (!addr[a].opt.ssl && !addr[a].opt.quic) {
          continue;
        }

        int addr_enabled = 0;
        ngx_http_core_srv_conf_t** srvp = addr[a].servers.elts;
        for (ngx_uint_t s = 0; s < addr[a].servers.nelts; s++) {
          ngx_http_ssl_ja4print_srv_conf_t* jscf =
              srvp[s]->ctx->srv_conf[ngx_http_ssl_ja4print_module.ctx_index];
          if (jscf != NULL && jscf->enable) {
            addr_enabled = 1;
            ngx_http_ssl_srv_conf_t* sscf =
                srvp[s]->ctx->srv_conf[ngx_http_ssl_module.ctx_index];
            ngx_http_ssl_ja4print_attach_ctx(sscf);
          }
        }

        if (addr_enabled && addr[a].default_server != NULL) {
          ngx_http_ssl_srv_conf_t* def_sscf =
              addr[a]
                  .default_server->ctx->srv_conf[ngx_http_ssl_module.ctx_index];
          ngx_http_ssl_ja4print_attach_ctx(def_sscf);
        }
      }
    }
  }

  for (ngx_uint_t s = 0; s < cmcf->servers.nelts; s++) {
    ngx_http_ssl_ja4print_srv_conf_t* jscf =
        cscfp[s]->ctx->srv_conf[ngx_http_ssl_ja4print_module.ctx_index];
    if (jscf != NULL && jscf->enable) {
      ngx_http_ssl_srv_conf_t* sscf =
          cscfp[s]->ctx->srv_conf[ngx_http_ssl_module.ctx_index];
      ngx_http_ssl_ja4print_attach_ctx(sscf);
    }
  }
  return NGX_OK;
#else
  ngx_log_error(NGX_LOG_EMERG, cf->log, 0,
                "ssl_ja4print: \"ssl_ja4print on;\" requires nginx to be built "
                "with --with-http_ssl_module");
  return NGX_ERROR;
#endif  // NGX_HTTP_SSL
}

static ngx_int_t ngx_http_ssl_ja4print_variable(ngx_http_request_t* r,
                                                ngx_http_variable_value_t* v,
                                                uintptr_t data) {
#if (NGX_HTTP_SSL)
  if (r->connection == NULL || r->connection->ssl == NULL ||
      r->connection->ssl->connection == NULL ||
      ngx_http_ssl_ja4print_ex_index == -1) {
    v->not_found = 1;
    return NGX_OK;
  }

  ngx_http_ssl_ja4print_srv_conf_t* jscf =
      ngx_http_get_module_srv_conf(r, ngx_http_ssl_ja4print_module);
  if (jscf == NULL || !jscf->enable) {
    v->not_found = 1;
    return NGX_OK;
  }

  ja4_parsed_t* parsed = SSL_get_ex_data(r->connection->ssl->connection,
                                         ngx_http_ssl_ja4print_ex_index);
  if (parsed == NULL) {
    v->not_found = 1;
    return NGX_OK;
  }

#if (NGX_QUIC)
  if (r->connection->quic != NULL) {
    ja4_parsed_set_proto(parsed, JA4_PROTO_QUIC);
  }
#endif

  ngx_http_ssl_ja4print_var_kind_t kind =
      (ngx_http_ssl_ja4print_var_kind_t)data;
  if (kind == NGX_JA4PRINT_VAR_STANDARD || kind == NGX_JA4PRINT_VAR_ORIGINAL) {
    const char* fp = (kind == NGX_JA4PRINT_VAR_STANDARD)
                         ? ja4_get_fingerprint(parsed)
                         : ja4_get_fingerprint_o(parsed);
    if (fp == NULL) {
      v->not_found = 1;
      return NGX_OK;
    }

    u_char* out = ngx_pnalloc(r->pool, JA4_FINGERPRINT_LEN);
    if (out == NULL) {
      return NGX_ERROR;
    }
    ngx_memcpy(out, fp, JA4_FINGERPRINT_LEN);
    v->data = out;
    v->len = JA4_FINGERPRINT_LEN;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;
    return NGX_OK;
  }

  size_t raw_len = (kind == NGX_JA4PRINT_VAR_RAW) ? ja4_raw_len(parsed)
                                                  : ja4_raw_o_len(parsed);
  u_char* out = ngx_pnalloc(r->pool, raw_len + 1U);
  if (out == NULL) {
    return NGX_ERROR;
  }

  size_t written = 0;
  ja4_status_t st =
      (kind == NGX_JA4PRINT_VAR_RAW)
          ? ja4_format_raw(parsed, (char*)out, raw_len + 1U, &written)
          : ja4_format_raw_o(parsed, (char*)out, raw_len + 1U, &written);
  if (st != JA4_OK) {
    v->not_found = 1;
    return NGX_OK;
  }

  v->data = out;
  v->len = written;
  v->valid = 1;
  v->no_cacheable = 0;
  v->not_found = 0;
  return NGX_OK;
#else
  v->not_found = 1;
  return NGX_OK;
#endif  // NGX_HTTP_SSL
}
