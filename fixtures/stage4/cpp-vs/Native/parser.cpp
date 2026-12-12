#include <cstdint>
#include <cstring>
// Deliberate defect for later stages: length field trusted from input.
int parse(const uint8_t* buf, size_t n, uint8_t* out) { uint16_t len = buf[0] | (buf[1] << 8); std::memcpy(out, buf + 2, len); return len; }
