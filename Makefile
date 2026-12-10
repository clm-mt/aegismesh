SHELL := /bin/bash
CARGO ?= $(HOME)/.cargo/bin/cargo
DC := docker compose -f lab/docker-compose.yml
BINS := keywitness-log keywitness-witness keywitness-controller keywitness-server keywitness-agent keywitness-client keywitness-recovery keywitness-gateway keywitness-verify keywitness-monitor

.PHONY: setup build test attack-test lab-up lab-down demo browser-demo benchmark sim formal clean-lab
setup:            ## toolchain check
	@$(CARGO) --version && docker compose version
build:            ## release binaries + lab image
	$(CARGO) build --release --bins
	mkdir -p lab/bin && cp $(addprefix target/release/,$(BINS)) lab/bin/
	docker build -q -t keywitness-lab:dev lab
test:             ## unit, property, integration and adversarial suites
	$(CARGO) test --workspace
attack-test:      ## in-process adversarial matrix + live network attacks
	$(CARGO) test -p keywitness-tests --test adversarial
	./scripts/lab-attacks.sh
lab/secrets/genesis.bin:
	target/release/keywitness-recovery lab-init --dir lab/secrets
lab-up: build lab/secrets/genesis.bin  ## start the laboratory
	$(DC) up -d
	./scripts/wait-ready.sh
demo: lab-up      ## authenticated connection, rotation, attacks
	./scripts/demo.sh
browser-demo: lab-up ## real browser -> gateway -> KeyWitness site (http://shop.keywitness.test.localhost:7777)
	./scripts/browser-demo.sh
benchmark:
	$(CARGO) run --release -p keywitness-tests --bin bench
sim:              ## 20-year growth simulation + state-tree scaling
	$(CARGO) run --release -p keywitness-tests --bin sim
lab-down:
	$(DC) down
clean-lab:        ## destroy lab state AND secrets
	$(DC) down -v; rm -rf lab/secrets lab/bin
