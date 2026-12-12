#include <cstring>

void test_overflow() {
  char tiny[4];
  strcpy(tiny, "abcdefgh");
}
