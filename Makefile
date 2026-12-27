CXXFLAGS ?= -O2 -Wall -Wextra
.PHONY: all test
all: build/agkor-desktop build/agkor build/events.jsonl
build/agkor-desktop: desktop/main.cpp desktop/ui.h desktop/activity.h desktop/chains.h desktop/handoff.h desktop/risk.h
	mkdir -p build
	$(CXX) $(CXXFLAGS) -std=c++17 -fPIC $< -o $@ $(shell pkg-config --cflags --libs Qt6Widgets)
build/agkor: src/main.rs src/lib.rs src/report.rs Cargo.toml Cargo.lock
	mkdir -p build
	cargo build --release --locked
	cp target/release/agkor $@
build/events.jsonl: events.jsonl
	mkdir -p build
	cp $< $@
test: all
	QT_QPA_PLATFORM=offscreen build/agkor-desktop --test
	cargo test --locked
	python3 -m unittest -q

.PHONY: deb
deb: all
	bash desktop/package.sh
