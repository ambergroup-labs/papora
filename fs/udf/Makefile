CXXFLAGS=-std=c++11 -O2 -Wall -I../
ifeq ("$(origin G)", "command line")
 CXXFLAGS += -g
endif

all: udf_standalone udf_wrapper.so

udf_standalone: udf_fuzzer.cc udf_standalone.cc udf_fuzzer.hh
	$(CXX) $(CXXFLAGS) -o $@ udf_fuzzer.cc udf_standalone.cc

udf_wrapper.so: udf_fuzzer.cc udf_wrapper.cc udf_fuzzer.hh
	$(CXX) -fPIC -shared $(CXXFLAGS) -o $@ udf_fuzzer.cc udf_wrapper.cc

clean:
	rm -f *.o udf_standalone udf_wrapper.so meta.img out.img
