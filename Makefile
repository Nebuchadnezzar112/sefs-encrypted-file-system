# SEFS Group 4 - build file
# make           build the SEFS objects, the key generator and the sefs command-line tool
# make test      build and run all tests
# make valgrind  run the tests under valgrind (memory-leak check)
# make clean     remove build output
# make ml-setup  create the Python venv (.venv) for Part B and install ml/requirements.txt
# make ml-test   run the Part B Python tests (also run by make test when .venv exists)
# make ml-run    run the full Part B pipeline (ml/run_part_b.sh)
# make dist      dist/sefs-group4-submission.zip from the committed tree (git archive HEAD: tracked files only)

CC      = gcc
CFLAGS  = -std=c11 -Wall -Wextra -Werror -O2 -g -Iinclude
LDLIBS  = -lcrypto

SRC     = src/sefs_format.c src/sefs_auth.c src/sefs_fs.c src/sefs_log.c
OBJ     = $(SRC:src/%.c=build/%.o)
TESTS   = build/test_auth build/test_fs build/test_full build/test_log
TOOLS   = build/sefs_keygen build/sefs

all: $(OBJ) $(TOOLS)

build/%.o: src/%.c include/*.h | build
	$(CC) $(CFLAGS) -c $< -o $@

build/test_%: tests/test_%.c $(OBJ) | build
	$(CC) $(CFLAGS) $< $(OBJ) -o $@ $(LDLIBS)

build/sefs_keygen: src/sefs_keygen.c $(OBJ) | build
	$(CC) $(CFLAGS) $< $(OBJ) -o $@ $(LDLIBS)

# sefs_keygen.c again, with its main() renamed so that "sefs keygen" can call it
build/sefs_keygen_cmd.o: src/sefs_keygen.c include/*.h | build
	$(CC) $(CFLAGS) -Dmain=sefs_keygen_main -c $< -o $@

build/sefs: src/sefs_cli.c build/sefs_keygen_cmd.o $(OBJ) | build
	$(CC) $(CFLAGS) $^ -o $@ $(LDLIBS)

build:
	mkdir -p build

test: $(TESTS) $(TOOLS)
	@for t in $(TESTS); do echo "== $$t"; ./$$t || exit 1; done
	@echo "== tests/test_cli.sh"; bash tests/test_cli.sh
	@echo "== tests/test_gui.sh"; bash tests/test_gui.sh
	@if [ -x .venv/bin/python ]; then $(MAKE) --no-print-directory ml-test; \
	 else echo "== ml tests skipped (no .venv: run make ml-setup)"; fi

valgrind: $(TESTS) $(TOOLS)
	@for t in $(TESTS); do \
	  SEFS_LOG_BENCH_N=20 valgrind --leak-check=full --show-leak-kinds=all --errors-for-leak-kinds=all \
	           --error-exitcode=1 -q ./$$t > /dev/null || exit 1; \
	  echo "valgrind clean: $$t"; done
	@SEFS_TEST_VALGRIND=1 bash tests/test_cli.sh > build/valgrind_cli.log 2>&1 || \
	  { cat build/valgrind_cli.log; exit 1; }
	@tail -n 1 build/valgrind_cli.log
	@echo "valgrind clean: build/sefs (every subcommand, via tests/test_cli.sh)"

clean:
	rm -rf build

ml-setup:
	python3 -m venv .venv
	.venv/bin/pip install --quiet --upgrade pip
	.venv/bin/pip install --quiet -r ml/requirements.txt

ml-test: $(TOOLS)
	@echo "== ml/tests (pytest)"; .venv/bin/python -m pytest ml/tests -q -p no:cacheprovider

ml-run: $(TOOLS)
	bash ml/run_part_b.sh

# Only committed, tracked files go in: no keys, passwd, store/, logs, .venv or ml/data (all gitignored).
# git archive -o overwrites an existing zip.
dist:
	@git diff --quiet HEAD -- || echo "WARNING: uncommitted changes are NOT in the zip (it is built from HEAD)"
	mkdir -p dist
	git archive --format=zip --prefix=sefs-group4/ -o dist/sefs-group4-submission.zip HEAD
	@echo "dist/sefs-group4-submission.zip: commit $$(git rev-parse --short HEAD), $$(git ls-tree -r HEAD --name-only | wc -l) files"

.PHONY: all test valgrind clean ml-setup ml-test ml-run dist
