SHELL := /bin/sh
OUT ?= $(abspath ../ptm-output)
MODE ?= Release
B := $(OUT)/$(MODE)
APP := $(B)/Plum Test Monitor.app
BIN := $(APP)/Contents/MacOS
ifneq ($(origin BUILD),command line)
BUILD := $(shell git rev-parse HEAD)
endif
CC := /usr/bin/clang
FLAGS = -arch arm64 -mmacosx-version-min=26.0 -D_DARWIN_C_SOURCE -std=c11 -Wall -Wextra -Werror -Isrc -DPTM_BUILD='"$(BUILD)"' $(EXTRA)
ifeq ($(MODE),Debug)
FLAGS += -O0 -gline-tables-only
else
FLAGS += -O2
endif
export TMPDIR := $(OUT)/tmp
export CLANG_MODULE_CACHE_PATH := $(OUT)/modules
XML = -I$(shell xcrun --sdk macosx --show-sdk-path)/usr/include/libxml2
METAL_LIBS := -lxml2 -framework CoreFoundation -framework Security -framework CoreGraphics -framework ImageIO
WATCH := src/watch_worker.c src/watch_bridge.m src/watch.c src/window_io.c src/adapter.c -framework AppKit -framework CoreGraphics -framework CoreFoundation -framework IOKit -lsqlite3
CORE := src/bundle.c src/assembly.c src/metal.c src/score.c src/pairs.c src/watch.c src/window_io.c src/vault.c src/common.c src/plan.c src/main.c src/host.c src/executor.c src/streams.c src/adapter.c
EXPORT := src/export.c
METRICS := src/metrics.c src/metrics_bridge.m -framework AppKit -framework CoreGraphics -framework IOKit -framework CoreFoundation
.PHONY: debug release helpers package verify test test-integration test-replay
release:
	@$(MAKE) MODE=Release package
debug:
	@$(MAKE) MODE=Debug package
helpers:
	@test "$(MODE)" = Debug || test "$(MODE)" = Release
	@mkdir -p "$(OUT)" "$(TMPDIR)"
	@mkdir -m 700 "$(B)"
	@mkdir -p "$(BIN)" "$(APP)/Contents/Resources/plans"
	$(CC) $(FLAGS) $(XML) tests/fixture.c tests/metal_fixture.c tests/score_fixture.c src/score.c tests/metrics_load.c src/common.c src/adapter.c $(METAL_LIBS) -lz -lsqlite3 -o "$(BIN)/ptm-fixture"
	$(CC) $(FLAGS) -dynamiclib -install_name @rpath/libplum_clock.dylib tests/clock_fixture.c -o "$(B)/libplum_clock.dylib"
	python3 -IB tests/fixture_apps.py "$(B)"
	$(CC) $(FLAGS) $(XML) -DPTM_FIXTURE_PINS -I"$(B)" $(CORE) $(EXPORT) $(METAL_LIBS) -lsqlite3 -lz -o "$(BIN)/ptm"
	$(CC) $(FLAGS) -fobjc-arc $(METRICS) -o "$(BIN)/ptm-sampler"
	$(CC) $(FLAGS) -fobjc-arc $(WATCH) -o "$(BIN)/ptm-watch"
package: helpers
	$(CC) $(FLAGS) -fobjc-arc src/menu.m -framework AppKit -framework QuartzCore -o "$(BIN)/PlumTestMonitor"
	cp plans/*.json "$(APP)/Contents/Resources/plans/"
	cp Info.plist "$(APP)/Contents/Info.plist"
	@for f in "$(BIN)"/*.dSYM; do if test -d "$$f"; then mkdir -p "$(B)/symbols"; mv "$$f" "$(B)/symbols/"; fi; done
	@set -e; for name in ptm ptm-watch ptm-sampler ptm-fixture PlumTestMonitor; do /usr/bin/codesign --force --sign - --timestamp=none "$(BIN)/$$name"; done
	codesign -f -s - --timestamp=none "$(APP)"
verify:
	@set -e; plutil -lint "$(APP)/Contents/Info.plist"; for f in "$(BIN)"/*; do file "$$f"; lipo -archs "$$f"; test "$$(lipo -archs "$$f")" = arm64; otool -L "$$f"; codesign --verify --strict --verbose=2 "$$f"; shasum -a 256 "$$f"; done
	codesign --verify --deep --strict --verbose=2 "$(APP)"
RESULT ?= $(OUT)/checks-$(MODE)
test: test-monitor-boundaries test-observation test-lifecycle
	@mkdir -p "$(TMPDIR)" "$(RESULT)" "$(B)"
	$(CC) $(FLAGS) src/common.c tests/core_test.c -lsqlite3 -o "$(B)/core-test"
	"$(B)/core-test" > "$(RESULT)/core.log"
	$(CC) $(FLAGS) src/adapter.c tests/adapter_test.c -lsqlite3 -o "$(B)/adapter-test"
	"$(B)/adapter-test" "$(CURDIR)/plans" "$(RESULT)/protocol" > "$(RESULT)/protocol.log"
	$(CC) $(FLAGS) tests/watch_trace_test.c src/adapter.c -lsqlite3 -o "$(B)/trace-test"
	"$(B)/trace-test" > "$(RESULT)/timing.log"
	$(CC) $(FLAGS) -fobjc-arc -DPTM_METRIC_TEST $(METRICS) tests/metrics_test.c -o "$(B)/metrics-test"
	"$(B)/metrics-test" > "$(RESULT)/metrics.log"
	$(CC) $(FLAGS) src/vault.c tests/vault_test.c -lsqlite3 -o "$(B)/vault-test"
	"$(B)/vault-test" "$(RESULT)" > "$(RESULT)/vault.log"
	$(CC) $(FLAGS) src/score.c tests/score_fixture.c tests/score_test.c -lsqlite3 -o "$(B)/score-test"
	"$(B)/score-test" "$(RESULT)/score" > "$(RESULT)/score.log"
	$(CC) $(FLAGS) -fobjc-arc -DPTM_WATCH_TEST tests/watch_test.c $(WATCH) -o "$(B)/watch-test"
	"$(B)/watch-test" "$(RESULT)" > "$(RESULT)/watch.log"
	$(CC) $(FLAGS) -fobjc-arc -DPTM_WATCH_TEST -DPTM_FRONT_TEST tests/front_sample_test.c tests/front_fake.m $(WATCH) -o "$(B)/front-test"
	"$(B)/front-test" "$(RESULT)" > "$(RESULT)/front.log"
	python3 -IB tools/score_audit.py --unit "$(RESULT)/score" > "$(RESULT)/score-audit.json"
	$(CC) $(FLAGS) $(XML) -DPTM_METAL_UNIT tests/metal_test.c src/assembly.c src/bundle.c tests/metal_fixture.c tests/score_fixture.c src/common.c src/adapter.c src/watch.c src/window_io.c src/score.c $(METAL_LIBS) -lz -lsqlite3 -o "$(B)/metal-test"
	"$(B)/metal-test" "$(CURDIR)/plans" "$(RESULT)/metal-unit" > "$(RESULT)/metal.log"
	$(CC) $(FLAGS) $(XML) tests/scene_ledger_test.c src/metal.c src/assembly.c src/bundle.c src/common.c src/adapter.c src/watch.c src/window_io.c src/score.c src/pairs.c $(METAL_LIBS) -lz -lsqlite3 -o "$(B)/scene-ledger-test"
	"$(B)/scene-ledger-test" "$(RESULT)/scene-ledger" > "$(RESULT)/scene-ledger.log"
	python3 -IB tests/audit_m32.py > "$(RESULT)/audit-m32.log"
	@for f in core metrics protocol vault score watch metal; do tail -1 "$(RESULT)/$$f.log"; done
test-integration:
	python3 -IB tests/integration.py "$(APP)" "$(RESULT)/native"
test-replay:
	python3 -IB tests/replay.py "$(APP)" "$(RESULT)/replay"
test-load:
	python3 -IB tests/metrics_cycles.py "$(APP)" "$(RESULT)/cycles"
ifeq ($(PTM_OFFLINE_ONLY),1)
	python3 -IB tools/headless_load.py "$(APP)" "$(RESULT)/overhead"
else
	python3 -IB tools/overhead.py "$(APP)" "$(RESULT)/overhead"
	python3 -IB tools/overhead.py --replay "$(RESULT)/overhead" > "$(RESULT)/overhead-recomputed.json"
endif

.PHONY: regression test-load diagnostics
regression: test-boundary
	@$(MAKE) MODE=Debug package verify test
	@$(MAKE) MODE=Release package verify test test-integration test-replay test-m3 test-m31 test-load
	python3 -IB tools/verify_run.py "$(OUT)/checks-Release" $(if $(filter 1,$(PTM_OFFLINE_ONLY)),--headless) > "$(OUT)/recomputed.json"
diagnostics:
	@set -e; for tool in address undefined thread; do \
	    $(MAKE) OUT="$(OUT)/$$tool" MODE=Debug EXTRA="-fsanitize=$$tool -fno-omit-frame-pointer -fno-sanitize-recover=all" helpers test; \
	done


.PHONY: test-m3 test-pairs
test-pairs:
	python3 -IB tests/pair_sweep.py "$(BIN)/ptm" "$(RESULT)/sweep"
	python3 -IB tools/pair_audit.py "$(RESULT)/sweep" > "$(RESULT)/paired.json"
test-m3: test-pairs
	python3 -IB tests/m3.py "$(APP)" "$(RESULT)/m3"
	python3 -IB tests/timing_audit.py "$(RESULT)/m3/shape" "$(RESULT)/m3/first-arm" "$(RESULT)/m3/arm-invalid" > "$(RESULT)/timing-audit.log"
	python3 -IB tools/m3_audit.py "$(RESULT)" > "$(RESULT)/m3-recomputed.json"

.PHONY: test-m31 lab-m31
# Standalone, fixture-only runner. Never copy it into the product.
LAB := $(RESULT)/lab/Contents
lab-m31:
	@mkdir -p "$(RESULT)" "$(TMPDIR)"
	@mkdir -m 700 "$(RESULT)/lab"
	@mkdir -p "$(LAB)/MacOS"
	cp -R "$(APP)/Contents/Helpers" "$(LAB)/"
	cp "$(BIN)/ptm-fixture" "$(BIN)/ptm-watch" "$(BIN)/ptm-sampler" "$(LAB)/MacOS/"
	$(CC) $(FLAGS) $(XML) -DPTM_ASSEMBLY_TEST -DPTM_FIXTURE_PINS -I"$(B)" $(CORE) $(EXPORT) $(METAL_LIBS) -lsqlite3 -lz -o "$(LAB)/MacOS/ptm"
	codesign -f -s - --timestamp=none "$(LAB)/MacOS/ptm"
	$(CC) $(FLAGS) -I"$(B)" -DPTM_FIXTURE_PINS tests/bundle_test.c src/bundle.c src/common.c $(METAL_LIBS) -lsqlite3 -o "$(RESULT)/bundle-test"
test-m31: lab-m31
	python3 -IB tests/m31.py "$(APP)" "$(RESULT)/lab" "$(RESULT)/m31"

# Offline tests and the field application never share a package directory.
# No plans, fixture binaries, synthetic pins, signing inputs or test hooks are
# copied into the field candidate. No engine template is touched by this target.
.PHONY: field field-package test-boundary
field:
	@$(MAKE) MODE=Field EXTRA= field-package
	@$(MAKE) MODE=Field EXTRA= verify
field-package:
	@test "$(MODE)" = Field && test -z "$(EXTRA)" && test -n "$(BUILD)"
	@mkdir -p "$(OUT)" "$(TMPDIR)"
	@mkdir -m 700 "$(B)"
	@mkdir -p "$(BIN)" "$(APP)/Contents/Resources"
	$(CC) $(FLAGS) -DPTM_FIELD_ONLY -include src/pack_scope.h $(XML) $(CORE) $(EXPORT) $(METAL_LIBS) -lsqlite3 -lz -o "$(BIN)/ptm"
	$(CC) $(FLAGS) -DPTM_FIELD_ONLY -include src/pack_scope.h -fobjc-arc $(METRICS) -o "$(BIN)/ptm-sampler"
	$(CC) $(FLAGS) -DPTM_FIELD_ONLY -include src/pack_scope.h -fobjc-arc $(WATCH) -o "$(BIN)/ptm-watch"
	$(CC) $(FLAGS) -DPTM_FIELD_ONLY -include src/pack_scope.h -fobjc-arc src/menu.m -framework AppKit -framework QuartzCore -o "$(BIN)/PlumTestMonitor"
	cp Info.plist "$(APP)/Contents/Info.plist"
	@set -e; for name in ptm ptm-watch ptm-sampler PlumTestMonitor; do /usr/bin/codesign --force --sign - --timestamp=none "$(BIN)/$$name"; done
	/usr/bin/codesign --force --sign - --timestamp=none "$(APP)"
	@python3 -IB tests/field_contents.py "$(APP)"

test-boundary:
	@mkdir -p "$(TMPDIR)" "$(OUT)/boundary"
	python3 -IB tests/pack_boundary.py "$(OUT)/boundary"

# Native, local test drivers. Neither target is packaged.
.PHONY: test-monitor-boundaries
test-monitor-boundaries:
	@mkdir -p "$(TMPDIR)" "$(RESULT)" "$(B)"
	$(CC) $(FLAGS) tests/monitor_boundary.c src/adapter.c -lsqlite3 -o "$(B)/monitor-boundary"
	"$(B)/monitor-boundary" > "$(RESULT)/monitor-boundary.log"
	$(CC) $(FLAGS) tests/monitor_queues.c src/watch.c src/adapter.c -lsqlite3 -o "$(B)/monitor-queues"
	"$(B)/monitor-queues" > "$(RESULT)/monitor-queues.log"

# Test executables only. No GUI bridge, live helper or engine is launched.
.PHONY: test-observation
OBSERVATION_DIR := $(RESULT)/observation
OBSERVATION_SOURCES := src/watch.c src/window_io.c src/adapter.c
test-observation:
	@mkdir -p "$(TMPDIR)" "$(RESULT)"
	@mkdir -m 700 "$(OBSERVATION_DIR)"
	$(CC) $(FLAGS) tests/watch_launch_test.c $(OBSERVATION_SOURCES) -lsqlite3 -o "$(OBSERVATION_DIR)/lookup"
	"$(OBSERVATION_DIR)/lookup"
	$(CC) $(FLAGS) tests/watch_observation_test.c $(OBSERVATION_SOURCES) -lsqlite3 -o "$(OBSERVATION_DIR)/windows"
	"$(OBSERVATION_DIR)/windows" "$(OBSERVATION_DIR)/window-data"
	$(CC) $(FLAGS) -DPTM_WATCH_TEST tests/watch_reader_test.c $(OBSERVATION_SOURCES) -lsqlite3 -o "$(OBSERVATION_DIR)/reader"
	"$(OBSERVATION_DIR)/reader" "$(OBSERVATION_DIR)/reader-data"
	python3 -IB tests/audit_observation.py "$(OBSERVATION_DIR)"

# Opt-in standalone replay. No linkage to the application or a live worker.
.PHONY: lifecycle test-lifecycle
LIFECYCLE_DIR := $(RESULT)/lifecycle
LIFECYCLE_CFLAGS = -Isrc/lifecycle $(FLAGS) -DPTM_R4 -DPTM_R3_HANDOFF -DPTM_R2_FORMAL -DPG_TEST
LIFECYCLE_ONE = $(LIFECYCLE_CFLAGS) -DPTM_PG_INTERNAL_ONLY
LIFECYCLE_TWO = $(LIFECYCLE_CFLAGS) -DPTM_R4_DUAL -DPTM_PG_DUAL_PRIMARY -DPTM_PANEL_TEST

lifecycle:
	@mkdir -p "$(TMPDIR)" "$(RESULT)"
	@mkdir -m 700 "$(LIFECYCLE_DIR)"
	$(CC) $(LIFECYCLE_ONE) src/lifecycle/review.c src/lifecycle/window_trace.c src/adapter.c -lsqlite3 -o "$(LIFECYCLE_DIR)/ptm-r4-review"

test-lifecycle: lifecycle
	$(CC) $(LIFECYCLE_ONE) -DPTM_WATCH_TEST tests/lifecycle/vectors.c src/adapter.c -lsqlite3 -o "$(LIFECYCLE_DIR)/vectors"
	$(CC) $(LIFECYCLE_ONE) tests/lifecycle/gpu.c -framework CoreFoundation -o "$(LIFECYCLE_DIR)/gpu"
	$(CC) $(LIFECYCLE_ONE) tests/lifecycle/ordinary.c -o "$(LIFECYCLE_DIR)/ordinary"
	$(CC) $(LIFECYCLE_ONE) tests/lifecycle/waiter.c -o "$(LIFECYCLE_DIR)/waiter"
	@set -e; for stage in s f; do \
	    extra=; if test "$$stage" = s; then extra=-DPTM_R4_SHORT; fi; \
	    $(CC) $(LIFECYCLE_TWO) $$extra -DR2_PANEL_INDEX=1 -DR2_PANEL_X=256 -DR2_PANEL_Y=1080 -DR2_TARGET_ID=71 tests/lifecycle/two_panels.c -framework CoreGraphics -o "$(LIFECYCLE_DIR)/panel-i-$$stage"; \
	    $(CC) $(LIFECYCLE_TWO) $$extra -DR2_PANEL_INDEX=0 -DR2_PANEL_X=0 -DR2_PANEL_Y=0 -DR2_TARGET_ID=91 tests/lifecycle/two_panels.c -framework CoreGraphics -o "$(LIFECYCLE_DIR)/panel-e-$$stage"; \
	done
	$(CC) $(LIFECYCLE_ONE) tests/lifecycle/projection.c -lsqlite3 -o "$(LIFECYCLE_DIR)/projection"
	/bin/bash tests/lifecycle/check_inputs.sh "$(LIFECYCLE_DIR)"
