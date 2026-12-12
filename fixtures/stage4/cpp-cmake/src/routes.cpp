#include "routes.h"
#define REGISTER_ROUTE(app, path, fn) CROW_ROUTE(app, path)(fn)
static crow::response refund(const crow::request& req) { long amount = std::stol(req.body); return crow::response(amount > 0 ? 200 : 400); }
void register_routes(crow::SimpleApp& app) { REGISTER_ROUTE(app, "/refunds", refund); }
