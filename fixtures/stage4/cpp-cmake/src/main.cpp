#include "crow.h"
#include "routes.h"
#include <cstring>

// Deliberate defects for later stages (Stage 5B / 10): never executed by CDAS.
void copy_name(char* dst, const char* src) { std::memcpy(dst, src, std::strlen(src) + 1); } // unbounded copy
void* alloc_items(unsigned int count, unsigned int size) { return std::malloc(count * size); } // overflow before allocation

int main() {
  crow::SimpleApp app;
  CROW_ROUTE(app, "/price/<int>")([](int id) { return crow::response(std::to_string(id)); });
  CROW_ROUTE(app, "/webhooks/payments").methods(crow::HTTPMethod::Post)([](const crow::request& req) {
    auto sig = req.get_header_value("X-Signature");
    return crow::response(sig.empty() ? 401 : 200);
  });
  register_routes(app);
  app.port(8080).run();
}
