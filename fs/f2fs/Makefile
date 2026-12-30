CXXFLAGS=-std=c++11 -O2 -I../
ifeq ("$(origin G)", "command line")
 CXXFLAGS += -g
endif

all: f2fs_standalone f2fs_wrapper.so

f2fs_standalone: f2fs_fuzzer.cc f2fs_standalone.cc f2fs_fuzzer.hh
	$(CXX) $(CXXFLAGS) -o $@ f2fs_fuzzer.cc f2fs_standalone.cc

f2fs_wrapper.so: f2fs_fuzzer.cc f2fs_wrapper.cc f2fs_fuzzer.hh
	$(CXX) -fPIC -shared $(CXXFLAGS) -o $@ f2fs_fuzzer.cc f2fs_wrapper.cc

clean:
	rm -f *.o f2fs_standalone f2fs_wrapper.so meta.img out.img
