SHELL := /bin/bash
CARGO ?= $(HOME)/.cargo/bin/cargo
DC := docker compose -f lab/docker-compose.yml
BINS := aegis-log aegis-witness aegis-controller aegis-server aegis-agent aegis-client aegis-recovery aegis-gateway aegis-verify

.PHONY: setup build test attack-test lab-up lab-down demo browser-demo benchmark sim formal clean-lab
setup:            ## toolchain check
	@$(CARGO) --version && docker compose version
build:            ## release binaries + lab image
	$(CARGO) build --release --bins
	mkdir -p lab/bin && cp $(addprefix target/release/,$(BINS)) lab/bin/
	docker build -q -t aegismesh-lab:dev lab
test:             ## unit, property, integration and adversarial suites
	$(CARGO) test --workspace
attack-test:      ## in-process adversarial matrix + live network attacks
	$(CARGO) test -p aegis-tests --test adversarial
	./scripts/lab-attacks.sh
lab/secrets/genesis.bin:
	target/release/aegis-recovery lab-init --dir lab/secrets
lab-up: build lab/secrets/genesis.bin  ## start the laboratory
	$(DC) up -d
	./scripts/wait-ready.sh
demo: lab-up      ## authenticated connection, rotation, attacks
	./scripts/demo.sh
browser-demo: lab-up ## real browser -> gateway -> AegisMesh site (http://shop.aegis.test.localhost:7777)
	./scripts/browser-demo.sh
benchmark:
	$(CARGO) run --release -p aegis-tests --bin bench
sim:              ## 20-year growth simulation + state-tree scaling
	$(CARGO) run --release -p aegis-tests --bin sim
lab-down:
	$(DC) down
clean-lab:        ## destroy lab state AND secrets
	$(DC) down -v; rm -rf lab/secrets lab/bin
