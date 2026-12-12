#include "crow.h"

#define MY_ROUTE(path) CROW_ROUTE(app, path)

void conditional(crow::SimpleApp& app) {
#ifdef ENABLE_ADMIN
  CROW_ROUTE(app, "/admin")([]() { return "admin"; });
#endif
  MY_ROUTE("/wrapped")([]() { return "w"; });
}
