// The engine's processor-spec compiler (turns .slaspec processor descriptions
// into the .sla files the decompiler loads), with its main() renamed so it can
// live inside the Tarnish binary. Run it as
// `tarnish compile-spec <in.slaspec> <out.sla>`.

#define main tarnish_compile_spec_main_impl
#include "slgh_compile.cc"
#undef main

extern "C" int tarnish_compile_spec_main(int argc, char **argv) {
  return tarnish_compile_spec_main_impl(argc, argv);
}
