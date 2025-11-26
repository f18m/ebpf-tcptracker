

# targets useful to understand how a simple Python3 HTTP server handles
# HTTP clients (i.e. understand which kernel syscalls are part of the flow)

SYSCALLS_SETUP = connect,accept,accept4,open,close,bind
SYSCALLS_DATAOUT = send,sendto,sendmsg,write
SYSCALLS = $(SYSCALLS_SETUP),$(SYSCALLS_DATAOUT)

http-server:
	sudo python3 dummy_http_server.py &
strace-http-server:
	sudo \
		strace -f -e $(SYSCALLS) \
			python3 dummy_http_server.py

http-traffic:
	for i in $$(seq 1 10000); do \
		wget -O /tmp/dummy_traffic localhost ; \
		sleep 1 ; \
	done
strace-http-client:
	strace -e $(SYSCALLS) \
		wget -O /tmp/dummy_traffic localhost

DOCKER_IMAGE_NAME ?= http_traffic_demo
DOCKER_TAG ?= latest

docker-build:
	@echo "Building Docker image $(DOCKER_IMAGE_NAME):$(DOCKER_TAG)"
	docker build -t $(DOCKER_IMAGE_NAME):$(DOCKER_TAG) .
