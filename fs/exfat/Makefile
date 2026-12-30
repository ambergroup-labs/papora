CXXFLAGS=-std=c++11 -O2 -Wall -I../
ifeq ("$(origin G)", "command line")
 CXXFLAGS += -g
endif

all: exfat_standalone exfat_wrapper.so

exfat_standalone: exfat_fuzzer.cc exfat_standalone.cc exfat_fuzzer.hh
	$(CXX) $(CXXFLAGS) -o $@ exfat_fuzzer.cc exfat_standalone.cc

exfat_wrapper.so: exfat_fuzzer.cc exfat_wrapper.cc exfat_fuzzer.hh
	$(CXX) -fPIC -shared $(CXXFLAGS) -o $@ exfat_fuzzer.cc exfat_wrapper.cc

clean:
	rm -f *.o exfat_standalone exfat_wrapper.so meta.img out.img
