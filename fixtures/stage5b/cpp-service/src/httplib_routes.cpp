#include <httplib.h>
#include <cstdlib>

void handle_echo(const httplib::Request& req, httplib::Response& res);

struct Router { void add_route(const char* p, int h); };

void serve(Router& router) {
  httplib::Server svr;
  svr.Get("/items", [](const httplib::Request& req, httplib::Response& res) {
    auto q = req.get_param_value("n");
    int n = atoi(q.c_str());
    void* p = malloc(n * 16);
    res.set_content("ok", "text/plain");
    free(p);
  });
  svr.Post("/echo", handle_echo);
  router.add_route("/custom", 1);
  svr.listen("0.0.0.0", 8080);
}

void handle_echo(const httplib::Request& req, httplib::Response& res) {
  res.set_content(req.body, "text/plain");
}
