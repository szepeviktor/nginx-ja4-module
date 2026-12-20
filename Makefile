NGINX_SOURCE ?= /usr/share/nginx/src
BUILD_DIR ?= $(CURDIR)/build
NGINX_BINARY ?= $(or $(shell command -v nginx),$(wildcard /usr/sbin/nginx))
NGINX_CONFIGURE ?= --with-compat --with-http_ssl_module --with-http_v2_module $(http_v3_flag)

# Probe only for a default build. Never replay arbitrary flags from nginx -V.
nginx_version = $(shell version=$$("$(NGINX_BINARY)" -V 2>&1) && printf '%s\n' "$$version")
detect_http_v3 = $(if $(findstring configure arguments:,$(1)),\
    $(filter --with-http_v3_module,$(1)),\
    $(error Cannot read configure arguments from "$(NGINX_BINARY)" -V. Set NGINX_BINARY or NGINX_CONFIGURE))
http_v3_flag = $(if $(NGINX_BINARY),$(call detect_http_v3,$(nginx_version)),\
    $(warning nginx not found. Building without HTTP/3 capture. Set NGINX_BINARY or NGINX_CONFIGURE to target HTTP/3))

.PHONY: all test integration clean
all:
	mkdir -p "$(BUILD_DIR)"
	cp -a "$(NGINX_SOURCE)/." "$(BUILD_DIR)/"
	cd "$(BUILD_DIR)" && ./configure $(NGINX_CONFIGURE) --add-dynamic-module="$(CURDIR)"
	$(MAKE) -C "$(BUILD_DIR)" -f objs/Makefile modules

test:
	python3 tests/test_ja4.py

integration:
	python3 tests/test_nginx.py
	python3 tests/test_reload.py
	NGINX_BUILD_DIR="$(BUILD_DIR)" python3 tests/test_allocations.py
	python3 tests/test_quic.py

clean:
	rm -rf build tests/__pycache__
