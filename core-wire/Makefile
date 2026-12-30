CXX := g++
CXXFLAGS := -std=c++20 -O3 -Wall -Wextra -Werror -Wpedantic -Wshadow -Iinclude
ASAN_FLAGS := -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Werror -Wpedantic -Wshadow -Iinclude

.PHONY: all test test-asan clean

all: build/libddil_wire.a

build:
	mkdir -p build

build/tactical_crypto.o: src/tactical_crypto.cpp include/tactical_crypto.h | build
	$(CXX) $(CXXFLAGS) -c src/tactical_crypto.cpp -o build/tactical_crypto.o

build/ddil_wire.o: src/ddil_wire.cpp include/ddil_wire.h include/tactical_crypto.h | build
	$(CXX) $(CXXFLAGS) -c src/ddil_wire.cpp -o build/ddil_wire.o

build/libddil_wire.a: build/tactical_crypto.o build/ddil_wire.o
	ar rcs build/libddil_wire.a build/tactical_crypto.o build/ddil_wire.o

test: build/libddil_wire.a
	$(CXX) $(CXXFLAGS) tests/test_wire.cpp build/libddil_wire.a -o build/test_wire
	./build/test_wire

test-asan: | build
	$(CXX) $(ASAN_FLAGS) src/tactical_crypto.cpp src/ddil_wire.cpp tests/test_wire.cpp -o build/test_wire_asan
	./build/test_wire_asan

clean:
	rm -rf build
