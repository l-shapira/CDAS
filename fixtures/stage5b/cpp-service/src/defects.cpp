#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <thread>

void overflow_literal() {
  char small[8];
  strcpy(small, "this literal is far longer than eight bytes");
}

void fits_literal() {
  char ok[32];
  strcpy(ok, "short");
}

void param_dest(char* dst) {
  strcpy(dst, "literal");
}

void read_line() {
  char line[64];
  gets(line);
}

void alloc_math(size_t n, size_t m) {
  char* p = (char*)malloc(n * m);
  int* q = new int[n + m];
  delete[] q;
  free(p);
}

void print_it(const char* user) {
  printf(user);
  printf("fixed %s\n", user);
}

void leaky() {
  FILE* f = fopen("/tmp/x", "r");
  std::thread t([] {});
  t.detach();
}

void* cast_it(long v) { return reinterpret_cast<void*>(v); }
