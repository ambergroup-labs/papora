ALL = image_test create_corpus program_show program_test afl executor combined fsfuzz poc lkl_mkseed
CC = gcc
CFLAGS += -I../lkl/tools/lkl/include -Wall -g -O2 -Wextra \
	 -Wno-unused-parameter \
	 -Wno-missing-field-initializers -fno-strict-aliasing \
	 -fno-omit-frame-pointer
CXX ?= g++
CXXFLAGS = -std=c++11 -g
CXXFLAGS += -fPIC -I../lkl/tools/lkl/include \
	 -Wall -g -O2 -Wextra \
	 -Wno-unused-parameter \
	 -Wno-missing-field-initializers -fno-strict-aliasing -pthread \
	 -fno-omit-frame-pointer

# specific c++ flags for our fuzzers
CXXFLAGS_executor.o += -fpermissive
CXXFLAGS_combined.o += -fpermissive
CXXFLAGS_poc.o += -fpermissive

# specific link flags for our fuzzers
LDLIBS += -lrt -lpthread -ldl

all: $(ALL)

image_test: image_test.o Image.o Utils.o Constants.o
	$(CXX) $(CXXFLAGS) -o $@ $^

create_corpus: create_corpus.o Image.o Program.o Utils.o Constants.o SyscallMutator.o
	$(CXX) $(CXXFLAGS) -o $@ $^

program_show: program_show.o Image.o Program.o Utils.o Constants.o
	$(CXX) $(CXXFLAGS) -o $@ $^

program_test: program_test.o Image.o Program.o Utils.o Constants.o
	$(CXX) $(CXXFLAGS) -o $@ $^

afl:
	make -C afl-image
	make -C afl-syscall 
	make -C afl-image-syscall 

# PAPORA-7.4: coverage runtime + fork server (no LLVM pass any more)
kafl-llvm-rt.o: afl-image/llvm_mode/kafl-llvm-rt.o.c
	$(CC) -O2 -g -w -Iafl-image -c -o $@ $<

# fork-friendly LKL host: coroutine threads, virtual clock, private memory disk
papora_host.o: papora_host.c papora_host.h
	$(CC) $(CFLAGS) -c -o $@ $<

clean-fuzzers:
	rm -f executor combined fsfuzz poc lkl_mkseed executor.o combined.o poc.o kafl-llvm-rt.o papora_host.o

%.o: %.cpp
	#@echo "append $(CXXFLAGS_$@) for $@"
	$(CXX) $(CXXFLAGS) $(CXXFLAGS_$@) -fPIC -c -o $@ $<

# executor (CPP)
executor: executor.o Image.o Program.o Utils.o Constants.o papora_host.o ../lkl/tools/lkl/liblkl.a kafl-llvm-rt.o
	# order matters
	$(CXX) $^ $(LDLIBS) -o $@

# combined (CPP)
combined: combined.o Image.o Program.o Utils.o Constants.o papora_host.o ../lkl/tools/lkl/liblkl.a kafl-llvm-rt.o
	$(CXX) $^ $(LDLIBS) -o $@

# fsfuzz (C)
fsfuzz: fsfuzz.c papora_host.o ../lkl/tools/lkl/liblkl.a kafl-llvm-rt.o
	$(CC) $(CFLAGS) $^ $(LDLIBS) -o $@

# poc (CPP)
poc: poc.o Image.o Program.o Utils.o Constants.o papora_host.o ../lkl/tools/lkl/liblkl.a kafl-llvm-rt.o
	$(CXX) $(CXXFLAGS) -o $@ $^ -ldl -lrt -pthread

# seed builder: fills a freshly formatted image through LKL
lkl_mkseed: lkl_mkseed.c ../lkl/tools/lkl/liblkl.a kafl-llvm-rt.o
	$(CC) $(CFLAGS) $^ $(LDLIBS) -o $@

.PHONY: clean clean-fuzzers
clean:
	rm -rf *.o
	rm -rf $(ALL)
	make -C afl-image clean
	make -C afl-syscall clean
	make -C afl-image-syscall clean
