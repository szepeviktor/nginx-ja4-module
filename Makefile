NGINX_SOURCE ?= /usr/share/nginx/src
BUILD_DIR ?= $(CURDIR)/build
NGINX_CONFIGURE ?= --with-compat --with-http_ssl_module --with-http_v2_module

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
