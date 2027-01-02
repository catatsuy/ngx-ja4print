CC ?= gcc
CLANG_FORMAT ?= clang-format
FUZZ_CC ?= clang
FUZZ_SECONDS ?= 30
OPENSSL_PREFIX ?= /usr

CFLAGS ?= -std=c11 -O1 -g -Wall -Wextra -Werror -Wpedantic -Wconversion -Wno-sign-conversion
SANITIZE_FLAGS = -fsanitize=address,undefined -fno-omit-frame-pointer
FUZZ_FLAGS = -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined

ifneq ($(OPENSSL_PREFIX),/usr)
  CPPFLAGS += -I$(OPENSSL_PREFIX)/include
  LDFLAGS  += -L$(OPENSSL_PREFIX)/lib -Wl,-rpath,$(OPENSSL_PREFIX)/lib
endif

LDLIBS = -lcrypto
FORMAT_FILES = src/ja4_parser.h src/ja4_parser.c src/ngx_http_ssl_ja4print_module.c \
               tests/test_ja4_parser.c tests/fuzz_ja4_parser.c \
               tests/e2e/quic_h3_client.c \
               tests/e2e/tls_ech_client.c tests/e2e/tls_psk_client.c

.PHONY: test fuzz format format-check clean

test: tests/test_ja4_parser
	./tests/test_ja4_parser

tests/test_ja4_parser: src/ja4_parser.c src/ja4_parser.h tests/test_ja4_parser.c
	$(CC) $(CFLAGS) $(SANITIZE_FLAGS) $(CPPFLAGS) src/ja4_parser.c tests/test_ja4_parser.c $(LDFLAGS) $(LDLIBS) -o $@

fuzz: tests/fuzz_ja4_parser
	python3 tests/fuzz_seeds.py tests/fuzz-corpus
	./tests/fuzz_ja4_parser -max_total_time=$(FUZZ_SECONDS) -max_len=131072 \
	  -artifact_prefix=tests/fuzz-corpus/ tests/fuzz-corpus

tests/fuzz_ja4_parser: src/ja4_parser.c src/ja4_parser.h tests/fuzz_ja4_parser.c
	$(FUZZ_CC) $(CFLAGS) $(FUZZ_FLAGS) $(CPPFLAGS) src/ja4_parser.c tests/fuzz_ja4_parser.c $(LDFLAGS) $(LDLIBS) -o $@

format:
	$(CLANG_FORMAT) -i $(FORMAT_FILES)

format-check:
	$(CLANG_FORMAT) --dry-run --Werror $(FORMAT_FILES)

clean:
	rm -f tests/test_ja4_parser tests/fuzz_ja4_parser
