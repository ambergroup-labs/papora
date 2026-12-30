CXXFLAGS=-std=c++11 -O2 -Wall -I../
ifeq ("$(origin G)", "command line")
 CXXFLAGS += -g
endif

all: hfsplus_standalone hfsplus_wrapper.so

hfsplus_standalone: hfsplus_fuzzer.cc hfsplus_standalone.cc hfsplus_fuzzer.hh
	$(CXX) $(CXXFLAGS) -o $@ hfsplus_fuzzer.cc hfsplus_standalone.cc

hfsplus_wrapper.so: hfsplus_fuzzer.cc hfsplus_wrapper.cc hfsplus_fuzzer.hh
	$(CXX) -fPIC -shared $(CXXFLAGS) -o $@ hfsplus_fuzzer.cc hfsplus_wrapper.cc

clean:
	rm -f *.o hfsplus_standalone hfsplus_wrapper.so meta.img out.img
