CXX := g++
CXXFLAGS := -std=c++20 -O3 -Wall -Wextra -Werror -Wpedantic -Wshadow -Iinclude
ASAN_FLAGS := -std=c++20 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Werror -Wpedantic -Wshadow -Iinclude

.PHONY: all test test-asan clean

all: build/libddil_fec.a

build:
	mkdir -p build

build/ddil_fec.o: src/ddil_fec.cpp include/ddil_fec.h | build
	$(CXX) $(CXXFLAGS) -c src/ddil_fec.cpp -o build/ddil_fec.o

build/libddil_fec.a: build/ddil_fec.o
	ar rcs build/libddil_fec.a build/ddil_fec.o

test: build/libddil_fec.a
	$(CXX) $(CXXFLAGS) tests/test_fec.cpp build/libddil_fec.a -o build/test_fec
	./build/test_fec

test-asan: | build
	$(CXX) $(ASAN_FLAGS) src/ddil_fec.cpp tests/test_fec.cpp -o build/test_fec_asan
	./build/test_fec_asan

clean:
	rm -rf build
