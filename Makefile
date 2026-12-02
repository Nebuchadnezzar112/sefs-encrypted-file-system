# SEFS Group 4 - build file
# make           build the SEFS objects
# make test      build and run all tests
# make valgrind  run the tests under valgrind (memory-leak check)
# make clean     remove build output

CC      = gcc
CFLAGS  = -std=c11 -Wall -Wextra -Werror -O2 -g -Iinclude
LDLIBS  = -lcrypto

SRC     = src/sefs_format.c src/sefs_auth.c
OBJ     = $(SRC:src/%.c=build/%.o)
TESTS   = build/test_auth

all: $(OBJ)

build/%.o: src/%.c include/*.h | build
	$(CC) $(CFLAGS) -c $< -o $@

build/test_%: tests/test_%.c $(OBJ) | build
	$(CC) $(CFLAGS) $< $(OBJ) -o $@ $(LDLIBS)

build:
	mkdir -p build

test: $(TESTS)
	@for t in $(TESTS); do echo "== $$t"; ./$$t || exit 1; done

valgrind: $(TESTS)
	@for t in $(TESTS); do \
	  valgrind --leak-check=full --show-leak-kinds=all --errors-for-leak-kinds=all \
	           --error-exitcode=1 -q ./$$t > /dev/null || exit 1; \
	  echo "valgrind clean: $$t"; done

clean:
	rm -rf build

.PHONY: all test valgrind clean
