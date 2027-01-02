#!/usr/bin/env bash
set -euo pipefail

# End-to-end verification script for ngx_http_ssl_ja4print_module.
# Environment variables:
#   NGINX_BIN          Path to nginx binary (required)
#   OPENSSL_PREFIX     Path to OpenSSL/LibreSSL install prefix (required)
#   DYNAMIC_MODULE_SO  Optional path to ngx_http_ssl_ja4print_module.so
#   QUIC_CLIENT_BIN    Optional prebuilt quic_h3_client binary (used when
#                      OPENSSL_PREFIX lacks OpenSSL's QUIC client API, e.g. LibreSSL)
#   REQUIRE_HTTP3     Set to 1 to fail rather than skip if no QUIC client is available

: "${NGINX_BIN:?NGINX_BIN is required}"
: "${OPENSSL_PREFIX:?OPENSSL_PREFIX is required}"
DYNAMIC_MODULE_SO="${DYNAMIC_MODULE_SO:-}"
QUIC_CLIENT_BIN="${QUIC_CLIENT_BIN:-}"
REQUIRE_HTTP3="${REQUIRE_HTTP3:-0}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
WORK_DIR="$(mktemp -d)"

cleanup() {
  if [ -f "${WORK_DIR}/nginx.pid" ]; then
    "${NGINX_BIN}" -p "${WORK_DIR}" -c "${WORK_DIR}/nginx.conf" -s quit >/dev/null 2>&1 || true
    sleep 0.5
  fi
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

OPENSSL_BIN="${OPENSSL_PREFIX}/bin/openssl"
if [ -d "${OPENSSL_PREFIX}/lib64" ] && { [ -f "${OPENSSL_PREFIX}/lib64/libssl.a" ] || [ -f "${OPENSSL_PREFIX}/lib64/libssl.so" ]; }; then
  OPENSSL_LIBDIR="${OPENSSL_PREFIX}/lib64"
else
  OPENSSL_LIBDIR="${OPENSSL_PREFIX}/lib"
fi

# Use system openssl for self-signed test certificate generation so flags do
# not depend on the target TLS library CLI (e.g. LibreSSL vs OpenSSL).
CERT_OPENSSL_BIN="$(command -v openssl || echo "${OPENSSL_BIN}")"

# Detect OpenSSL ECH support (OpenSSL 4.0+) and OpenSSL QUIC client API (OpenSSL 3.2+).
HAS_ECH=0
if [ -f "${OPENSSL_PREFIX}/include/openssl/ech.h" ] && \
   OPENSSL_CONF=/etc/ssl/openssl.cnf LD_LIBRARY_PATH="${OPENSSL_LIBDIR}" "${OPENSSL_BIN}" ech -help >/dev/null 2>&1; then
  HAS_ECH=1
fi

HAS_OSSL_QUIC_CLIENT=0
if [ -f "${OPENSSL_PREFIX}/include/openssl/quic.h" ]; then
  HAS_OSSL_QUIC_CLIENT=1
fi

IS_LIBRESSL=0
if "${NGINX_BIN}" -V 2>&1 | grep -q 'LibreSSL'; then
  IS_LIBRESSL=1
fi

echo "E2E environment: nginx=$(${NGINX_BIN} -v 2>&1) ssl_dir=${OPENSSL_PREFIX} libressl=${IS_LIBRESSL} has_ech=${HAS_ECH} has_ossl_quic_client=${HAS_OSSL_QUIC_CLIENT} dynamic=${DYNAMIC_MODULE_SO:-no}"

# Build E2E test clients against the target TLS library.
CC_ARGS=(-O2 -Wall -Werror "-I${OPENSSL_PREFIX}/include" "-L${OPENSSL_LIBDIR}" "-Wl,-rpath,${OPENSSL_LIBDIR}")
gcc "${CC_ARGS[@]}" "${SCRIPT_DIR}/tls_ech_client.c" -o "${WORK_DIR}/tls_ech_client" -lssl -lcrypto -lpthread -ldl
gcc "${CC_ARGS[@]}" "${SCRIPT_DIR}/tls_psk_client.c" -o "${WORK_DIR}/tls_psk_client" -lssl -lcrypto -lpthread -ldl

if [ "${HAS_OSSL_QUIC_CLIENT}" -eq 1 ]; then
  gcc "${CC_ARGS[@]}" "${SCRIPT_DIR}/quic_h3_client.c" -o "${WORK_DIR}/quic_h3_client" -lssl -lcrypto -lpthread -ldl
  QUIC_CLIENT_BIN="${WORK_DIR}/quic_h3_client"
fi
if [ "${REQUIRE_HTTP3}" -eq 1 ] && [ -z "${QUIC_CLIENT_BIN}" ]; then
  echo "FAIL [HTTP/3]: no QUIC client available" >&2
  exit 1
fi

mkdir -p "${WORK_DIR}/certs" "${WORK_DIR}/logs"
"${CERT_OPENSSL_BIN}" req \
  -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "${WORK_DIR}/certs/public.key" -out "${WORK_DIR}/certs/public.crt" -days 7 \
  -subj "/CN=public.example.com" -addext "subjectAltName=DNS:public.example.com" >/dev/null 2>&1
"${CERT_OPENSSL_BIN}" req \
  -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "${WORK_DIR}/certs/secret.key" -out "${WORK_DIR}/certs/secret.crt" -days 7 \
  -subj "/CN=secret.example.com" -addext "subjectAltName=DNS:secret.example.com" >/dev/null 2>&1

ECH_DIRECTIVE=""
ECH_RESP_FIELDS=""
ECH_B64=""
if [ "${HAS_ECH}" -eq 1 ]; then
  OPENSSL_CONF=/etc/ssl/openssl.cnf LD_LIBRARY_PATH="${OPENSSL_LIBDIR}" "${OPENSSL_BIN}" ech \
    -public_name public.example.com -out "${WORK_DIR}/certs/ech.pem"
  ECH_B64="$(awk '/BEGIN ECHCONFIG/{f=1;next}/END ECHCONFIG/{f=0}f' "${WORK_DIR}/certs/ech.pem" | tr -d '\n')"
  ECH_DIRECTIVE="ssl_ech_file ${WORK_DIR}/certs/ech.pem;"
  ECH_RESP_FIELDS='ech=$ssl_ech_status outer=$ssl_ech_outer_server_name '
fi

LOAD_MODULE_LINE=""
if [ -n "${DYNAMIC_MODULE_SO}" ]; then
  LOAD_MODULE_LINE="load_module ${DYNAMIC_MODULE_SO};"
fi

cat > "${WORK_DIR}/nginx.conf" <<EOF
${LOAD_MODULE_LINE}
worker_processes 1;
pid ${WORK_DIR}/nginx.pid;
error_log ${WORK_DIR}/logs/error.log notice;

events {
    worker_connections 128;
}

http {
    client_body_temp_path ${WORK_DIR}/client_body_temp;
    proxy_temp_path ${WORK_DIR}/proxy_temp;
    fastcgi_temp_path ${WORK_DIR}/fastcgi_temp;
    uwsgi_temp_path ${WORK_DIR}/uwsgi_temp;
    scgi_temp_path ${WORK_DIR}/scgi_temp;

    log_format json escape=json
        '{"time":"\$time_iso8601",'
        '"host":"\$remote_addr",'
        '"protocol":"\$server_protocol",'
        '"uri":"\$request_uri",'
        '"sni":"\$ssl_server_name",'
        '"sess_reused":"\$ssl_session_reused",'
        '"ja4":"\$ssl_ja4print",'
        '"ja4_r":"\$ssl_ja4print_r",'
        '"ja4_o":"\$ssl_ja4print_o",'
        '"ja4_ro":"\$ssl_ja4print_ro"}';

    access_log ${WORK_DIR}/logs/access.log json;

    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:SSL:1m;
    ssl_session_timeout 5m;
    ssl_session_tickets on;
    ${ECH_DIRECTIVE}

    server {
        listen 127.0.0.1:19080;
        server_name plain.example.com;
        ssl_ja4print on;
        location / {
            return 200 "plain ja4=[\$ssl_ja4print] ja4_r=[\$ssl_ja4print_r] ja4_o=[\$ssl_ja4print_o] ja4_ro=[\$ssl_ja4print_ro]\n";
        }
    }

    server {
        listen 127.0.0.1:19443 ssl default_server;
        listen 127.0.0.1:19443 quic reuseport default_server;
        http2 on;
        http3 on;
        server_name public.example.com;
        ssl_ja4print on;
        ssl_certificate ${WORK_DIR}/certs/public.crt;
        ssl_certificate_key ${WORK_DIR}/certs/public.key;
        location / {
            return 200 "srv=public proto=\$server_protocol reused=\$ssl_session_reused ${ECH_RESP_FIELDS}ja4=\$ssl_ja4print ja4_o=\$ssl_ja4print_o\n";
        }
    }

    server {
        listen 127.0.0.1:19443 ssl;
        listen 127.0.0.1:19443 quic;
        http2 on;
        http3 on;
        server_name secret.example.com;
        ssl_ja4print on;
        ssl_certificate ${WORK_DIR}/certs/secret.crt;
        ssl_certificate_key ${WORK_DIR}/certs/secret.key;
        location / {
            return 200 "srv=secret proto=\$server_protocol reused=\$ssl_session_reused ${ECH_RESP_FIELDS}ja4=\$ssl_ja4print ja4_o=\$ssl_ja4print_o\n";
        }
    }

    server {
        listen 127.0.0.1:19445 ssl default_server;
        server_name off.example.com;
        ssl_ja4print off;
        ssl_certificate ${WORK_DIR}/certs/public.crt;
        ssl_certificate_key ${WORK_DIR}/certs/public.key;
        location / {
            return 200 "srv=off ja4=[\$ssl_ja4print]\n";
        }
    }

    server {
        listen 127.0.0.1:19445 ssl;
        server_name on.example.com;
        ssl_ja4print on;
        ssl_certificate ${WORK_DIR}/certs/secret.crt;
        ssl_certificate_key ${WORK_DIR}/certs/secret.key;
        location / {
            return 200 "srv=on ja4=[\$ssl_ja4print]\n";
        }
    }
}
EOF

"${NGINX_BIN}" -p "${WORK_DIR}" -c "${WORK_DIR}/nginx.conf" -t
"${NGINX_BIN}" -p "${WORK_DIR}" -c "${WORK_DIR}/nginx.conf"
sleep 0.5

assert_match() {
  local label="$1"
  local actual="$2"
  local regex="$3"
  if ! printf '%s' "${actual}" | grep -Eq "${regex}"; then
    echo "FAIL [${label}]: output did not match /${regex}/" >&2
    echo "  actual: ${actual}" >&2
    cat "${WORK_DIR}/logs/error.log" >&2 || true
    exit 1
  fi
  echo "PASS [${label}]: ${actual}"
}

# 1. Plain HTTP
OUT="$(curl -fsS http://127.0.0.1:19080/plain)"
assert_match "plain HTTP" "${OUT}" '^plain ja4=\[\] ja4_r=\[\] ja4_o=\[\] ja4_ro=\[\]$'

# 2. HTTP/1.1 TLS
OUT="$(curl -fsSk --http1.1 --resolve public.example.com:19443:127.0.0.1 https://public.example.com:19443/h1)"
assert_match "HTTP/1.1 TLS" "${OUT}" 'proto=HTTP/1\.1 .*ja4=t13d[0-9]{4}h1_[0-9a-f]{12}_[0-9a-f]{12}'

# 3. HTTP/2 TLS
OUT="$(curl -fsSk --http2 --resolve public.example.com:19443:127.0.0.1 https://public.example.com:19443/h2)"
assert_match "HTTP/2 TLS" "${OUT}" 'proto=HTTP/2\.0 .*ja4=t13d[0-9]{4}h2_[0-9a-f]{12}_[0-9a-f]{12}'

# 4. HTTP/3 QUIC (when OpenSSL QUIC client or prebuilt QUIC_CLIENT_BIN is available)
TESTED_H3=0
if [ -n "${QUIC_CLIENT_BIN}" ]; then
  OUT="$("${QUIC_CLIENT_BIN}" 127.0.0.1 19443 public.example.com)"
  assert_match "HTTP/3 QUIC" "${OUT}" 'proto=HTTP/3\.0 .*ja4=q13d[0-9]{4}h3_[0-9a-f]{12}_[0-9a-f]{12}'
  TESTED_H3=1
else
  echo "SKIP [HTTP/3]: no QUIC client available"
fi

# 5. Selective SNI (default_server off, non-default on)
OUT="$(curl -fsSk --http1.1 --resolve off.example.com:19445:127.0.0.1 https://off.example.com:19445/off)"
assert_match "SNI default_server off" "${OUT}" '^srv=off ja4=\[\]$'

OUT="$(curl -fsSk --http1.1 --resolve on.example.com:19445:127.0.0.1 https://on.example.com:19445/on)"
assert_match "SNI non-default on" "${OUT}" '^srv=on ja4=\[t13d[0-9]{4}h1_[0-9a-f]{12}_[0-9a-f]{12}\]$'

# 6. TLS 1.2 check (verifies legacy_version path without TLS 1.3)
OUT="$(curl -fsSk --http1.1 --tlsv1.2 --tls-max 1.2 --resolve public.example.com:19443:127.0.0.1 https://public.example.com:19443/tls12)"
assert_match "HTTP/1.1 TLS 1.2" "${OUT}" 'proto=HTTP/1\.1 .*ja4=t12d[0-9]{4}h1_[0-9a-f]{12}_[0-9a-f]{12}'

# 7. TLS 1.3 PSK Session Resumption (LibreSSL does not issue TLS 1.3 tickets)
if [ "${IS_LIBRESSL}" -eq 0 ]; then
  PSK_OUT="$("${WORK_DIR}/tls_psk_client" 127.0.0.1 19443 public.example.com | grep '^srv=')"
  FULL_LINE="$(printf '%s\n' "${PSK_OUT}" | sed -n '1p')"
  RESUMED_LINE="$(printf '%s\n' "${PSK_OUT}" | sed -n '2p')"
  assert_match "PSK full handshake" "${FULL_LINE}" 'reused=\. .*ja4=t13d[0-9]{4}h1_[0-9a-f]{12}_[0-9a-f]{12}'
  assert_match "PSK resumed handshake" "${RESUMED_LINE}" 'reused=r .*ja4=t13d[0-9]{4}h1_[0-9a-f]{12}_[0-9a-f]{12}'
fi

# 8. ECH (TCP and HTTP/3) when OpenSSL 4.0+ is used
if [ "${HAS_ECH}" -eq 1 ]; then
  OUT="$("${WORK_DIR}/tls_ech_client" 127.0.0.1 19443 secret.example.com "${ECH_B64}" public.example.com 0 | grep '^srv=')"
  assert_match "TCP + ECH" "${OUT}" 'srv=secret .*ech=SUCCESS outer=public\.example\.com ja4=t13d[0-9]{4}h1_[0-9a-f]{12}_[0-9a-f]{12}'

  if [ -n "${QUIC_CLIENT_BIN}" ]; then
    OUT="$("${QUIC_CLIENT_BIN}" 127.0.0.1 19443 secret.example.com "${ECH_B64}" public.example.com 0)"
    assert_match "HTTP/3 + ECH" "${OUT}" 'srv=secret proto=HTTP/3\.0 .*ech=SUCCESS outer=public\.example\.com ja4=q13d[0-9]{4}h3_[0-9a-f]{12}_[0-9a-f]{12}'
  fi
fi

# 9. Reload safety check
"${NGINX_BIN}" -p "${WORK_DIR}" -c "${WORK_DIR}/nginx.conf" -s reload
sleep 0.5
OUT="$(curl -fsSk --http2 --resolve public.example.com:19443:127.0.0.1 https://public.example.com:19443/after-reload)"
assert_match "Post-reload HTTP/2" "${OUT}" 'proto=HTTP/2\.0 .*ja4=t13d[0-9]{4}h2_[0-9a-f]{12}_[0-9a-f]{12}'

# 10. Verify JSON access log entries are valid JSON with expected JA4 fields
python3 - "${WORK_DIR}/logs/access.log" "${TESTED_H3}" <<'PY'
import json, re, sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    entries = [json.loads(line) for line in f if line.strip()]

tested_h3 = sys.argv[2] == "1"

plain = [e for e in entries if e["uri"] == "/plain"]
assert plain and plain[0]["ja4"] == "" and plain[0]["ja4_r"] == "", f"unexpected plain entry: {plain}"

h2 = [e for e in entries if e["protocol"] == "HTTP/2.0"]
assert h2, "missing HTTP/2.0 JSON access log entry"
assert re.match(r"^t13d[0-9]{4}h2_[0-9a-f]{12}_[0-9a-f]{12}$", h2[0]["ja4"]), f"bad HTTP/2 ja4: {h2[0]}"

if tested_h3:
    h3 = [e for e in entries if e["protocol"] == "HTTP/3.0"]
    assert h3, "missing HTTP/3.0 JSON access log entry"
    assert re.match(r"^q13d[0-9]{4}h3_[0-9a-f]{12}_[0-9a-f]{12}$", h3[0]["ja4"]), f"bad HTTP/3 ja4: {h3[0]}"
    assert "0039" in h3[0]["ja4_r"], f"missing 0039 in HTTP/3 ja4_r: {h3[0]}"
    print(f"PASS [JSON access log]: validated {len(entries)} JSON log lines (HTTP/2 ja4={h2[0]['ja4']}, HTTP/3 ja4={h3[0]['ja4']})")
else:
    print(f"PASS [JSON access log]: validated {len(entries)} JSON log lines (HTTP/2 ja4={h2[0]['ja4']})")
PY

# 11. Verify nginx -t rejects $ssl_ja4print* usage when ssl_ja4print on; is not enabled anywhere
cat > "${WORK_DIR}/nginx-missing-enable-log.conf" <<EOF
${LOAD_MODULE_LINE}
worker_processes 1;
pid ${WORK_DIR}/nginx-test.pid;
error_log ${WORK_DIR}/logs/error-test.log notice;
events { worker_connections 16; }
http {
    log_format json escape=json '{"ja4":"\$ssl_ja4print"}';
    server {
        listen 127.0.0.1:19446 ssl;
        ssl_certificate ${WORK_DIR}/certs/public.crt;
        ssl_certificate_key ${WORK_DIR}/certs/public.key;
        location / { return 200 "ok\n"; }
    }
}
EOF
set +e
ERR_OUT="$("${NGINX_BIN}" -p "${WORK_DIR}" -c "${WORK_DIR}/nginx-missing-enable-log.conf" -t 2>&1)"
ERR_RC=$?
set -e
if [ "${ERR_RC}" -eq 0 ]; then
  echo "FAIL [nginx -t missing ssl_ja4print on in log_format]: expected non-zero exit code" >&2
  exit 1
fi
assert_match "nginx -t rejects \$ssl_ja4print without ssl_ja4print on" "${ERR_OUT}" 'ssl_ja4print: "\$ssl_ja4print" variable is used, but "ssl_ja4print on;" is not enabled'

cat > "${WORK_DIR}/nginx-missing-enable-var.conf" <<EOF
${LOAD_MODULE_LINE}
worker_processes 1;
pid ${WORK_DIR}/nginx-test.pid;
error_log ${WORK_DIR}/logs/error-test.log notice;
events { worker_connections 16; }
http {
    server {
        listen 127.0.0.1:19446 ssl;
        ssl_certificate ${WORK_DIR}/certs/public.crt;
        ssl_certificate_key ${WORK_DIR}/certs/public.key;
        location / { return 200 "\$ssl_ja4print_r\n"; }
    }
}
EOF
set +e
ERR_OUT="$("${NGINX_BIN}" -p "${WORK_DIR}" -c "${WORK_DIR}/nginx-missing-enable-var.conf" -t 2>&1)"
ERR_RC=$?
set -e
if [ "${ERR_RC}" -eq 0 ]; then
  echo "FAIL [nginx -t missing ssl_ja4print on in return]: expected non-zero exit code" >&2
  exit 1
fi
assert_match "nginx -t rejects \$ssl_ja4print_r without ssl_ja4print on" "${ERR_OUT}" 'ssl_ja4print: "\$ssl_ja4print_r" variable is used, but "ssl_ja4print on;" is not enabled'

cat > "${WORK_DIR}/nginx-unused.conf" <<EOF
${LOAD_MODULE_LINE}
worker_processes 1;
pid ${WORK_DIR}/nginx-test.pid;
error_log ${WORK_DIR}/logs/error-test.log notice;
events { worker_connections 16; }
http {
    server {
        listen 127.0.0.1:19446 ssl;
        ssl_certificate ${WORK_DIR}/certs/public.crt;
        ssl_certificate_key ${WORK_DIR}/certs/public.key;
        location / { return 200 "ok\n"; }
    }
}
EOF
"${NGINX_BIN}" -p "${WORK_DIR}" -c "${WORK_DIR}/nginx-unused.conf" -t >/dev/null 2>&1
echo "PASS [nginx -t allows dormant module when neither ssl_ja4print on nor \$ssl_ja4print* is used]"

# 12. Unload a dynamic module without restarting the master, then load it again.
# This exercises the lifetime of the SSL ex_data index across dlclose().
if [ -n "${DYNAMIC_MODULE_SO}" ]; then
  cp "${WORK_DIR}/nginx.conf" "${WORK_DIR}/nginx-with-module.conf"
  cat > "${WORK_DIR}/nginx.conf" <<EOF
worker_processes 1;
pid ${WORK_DIR}/nginx.pid;
error_log ${WORK_DIR}/logs/error.log notice;
events { worker_connections 128; }
http {
    client_body_temp_path ${WORK_DIR}/client_body_temp;
    proxy_temp_path ${WORK_DIR}/proxy_temp;
    fastcgi_temp_path ${WORK_DIR}/fastcgi_temp;
    uwsgi_temp_path ${WORK_DIR}/uwsgi_temp;
    scgi_temp_path ${WORK_DIR}/scgi_temp;
    server {
        listen 127.0.0.1:19443 ssl;
        server_name public.example.com;
        ssl_certificate ${WORK_DIR}/certs/public.crt;
        ssl_certificate_key ${WORK_DIR}/certs/public.key;
        location / { return 200 "module-unloaded\n"; }
    }
}
EOF
  wait_for_tls_response() {
    local regex="$1"
    local out=""
    for _ in {1..50}; do
      if out="$(curl -fsSk --max-time 2 --http1.1 -H 'Connection: close' \
        --resolve public.example.com:19443:127.0.0.1 \
        https://public.example.com:19443/module-reload 2>/dev/null)" &&
        printf '%s' "${out}" | grep -Eq "${regex}"; then
        printf '%s' "${out}"
        return 0
      fi
      sleep 0.1
    done
    echo "FAIL [dynamic module reload]: no matching TLS response" >&2
    cat "${WORK_DIR}/logs/error.log" >&2
    return 1
  }

  # During a graceful reload, old and new workers can both accept connections.
  # Wait until the previous worker processes have exited before asserting that
  # every subsequent TLS connection uses the new configuration.
  MASTER_PID="$(cat "${WORK_DIR}/nginx.pid")"
  reload_and_wait() {
    local old_workers
    old_workers="$(pgrep -P "${MASTER_PID}" -f 'nginx: worker process')"
    "${NGINX_BIN}" -p "${WORK_DIR}" -c "${WORK_DIR}/nginx.conf" -s reload

    local pid
    for pid in ${old_workers}; do
      for _ in {1..100}; do
        if ! kill -0 "${pid}" 2>/dev/null; then
          break
        fi
        sleep 0.1
      done
      if kill -0 "${pid}" 2>/dev/null; then
        echo "FAIL [dynamic module reload]: previous worker ${pid} did not exit" >&2
        cat "${WORK_DIR}/logs/error.log" >&2
        return 1
      fi
    done
  }

  reload_and_wait
  OUT="$(wait_for_tls_response '^module-unloaded$')"
  assert_match "dynamic module unloaded" "${OUT}" '^module-unloaded$'

  # Make fresh TLS connections and close them so SSL_free() runs after reload.
  for _ in {1..3}; do
    OUT="$(curl -fsSk --max-time 2 --http1.1 -H 'Connection: close' \
      --resolve public.example.com:19443:127.0.0.1 \
      https://public.example.com:19443/module-unloaded)"
    assert_match "TLS after module unload" "${OUT}" '^module-unloaded$'
  done

  mv "${WORK_DIR}/nginx-with-module.conf" "${WORK_DIR}/nginx.conf"
  reload_and_wait
  OUT="$(wait_for_tls_response 'srv=public .*ja4=t13d[0-9]{4}h1_[0-9a-f]{12}_[0-9a-f]{12}')"
  assert_match "dynamic module loaded again" "${OUT}" 'srv=public .*ja4=t13d[0-9]{4}h1_[0-9a-f]{12}_[0-9a-f]{12}'
  sleep 0.5

  if [ "$(cat "${WORK_DIR}/nginx.pid")" != "${MASTER_PID}" ] ||
    grep -Eq 'worker process .* exited on signal|segmentation fault' "${WORK_DIR}/logs/error.log"; then
    echo "FAIL [dynamic module reload]: master restarted or worker crashed" >&2
    cat "${WORK_DIR}/logs/error.log" >&2
    exit 1
  fi
fi

echo "All E2E tests passed!"
