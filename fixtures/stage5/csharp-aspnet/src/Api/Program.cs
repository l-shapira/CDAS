using Shop.Endpoints;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
builder.Services.AddSignalR();
builder.Services.AddGrpc();
var app = builder.Build();

app.MapControllers();
app.MapControllerRoute("default", "{controller=Home}/{action=Index}/{id?}");
app.MapRazorPages();

var api = app.MapGroup("/api/v2").RequireAuthorization();
api.MapGet("/items", () => "items");
api.MapPost("/items/{id}", Handlers.Create).AllowAnonymous();
app.MapMethods("/multi", new[] { "GET", "POST" }, () => "multi");
app.MapGet("/ping", () => "pong");
app.MapPost("/webhooks/stripe", (HttpRequest req) => Results.Ok());
app.MapGet(Names.Dynamic, () => "d");
app.MapHub<Shop.Hubs.ChatHub>("/hubs/chat");
app.MapGrpcService<PricingService>();
app.MapOrders();
app.Use(async (ctx, next) => { await next(); });
app.Run();

static class Handlers
{
    public static IResult Create(int id) => Results.Ok(id);
}
