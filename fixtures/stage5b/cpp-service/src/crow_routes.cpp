#include "crow.h"
#include <cstring>
#include <string>

void store(const char* data);

int main() {
  crow::SimpleApp app;
  CROW_ROUTE(app, "/pay").methods("POST"_method)([](const crow::request& req) {
    std::string body = req.body;
    char name[16];
    strcpy(name, body.c_str());
    store(name);
    return crow::response(200);
  });
  CROW_ROUTE(app, "/health")([]() { return "ok"; });
  std::string dynamic = "/dyn";
  CROW_ROUTE(app, dynamic)([]() { return "dyn"; });
  app.port(18080).run();
}
