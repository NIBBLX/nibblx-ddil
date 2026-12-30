CXX := g++
CXXFLAGS := -std=c++20 -O3 -Wall -Wextra -Werror -Wpedantic -Wshadow -Iinclude
ASAN_FLAGS := -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Werror -Wpedantic -Wshadow -Iinclude

.PHONY: all test test-asan clean

all: build/libddil_crdt.a

build:
	mkdir -p build

build/ddil_crdt.o: src/ddil_crdt.cpp include/ddil_crdt.h | build
	$(CXX) $(CXXFLAGS) -c src/ddil_crdt.cpp -o build/ddil_crdt.o

build/libddil_crdt.a: build/ddil_crdt.o
	ar rcs build/libddil_crdt.a build/ddil_crdt.o

test: build/libddil_crdt.a
	$(CXX) $(CXXFLAGS) tests/test_crdt.cpp build/libddil_crdt.a -o build/test_crdt
	./build/test_crdt

test-asan: | build
	$(CXX) $(ASAN_FLAGS) src/ddil_crdt.cpp tests/test_crdt.cpp -o build/test_crdt_asan
	./build/test_crdt_asan

clean:
	rm -rf build
