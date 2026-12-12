var builder = WebApplication.CreateBuilder(args);
builder.Services.AddControllers();
builder.Services.AddGrpc();
var app = builder.Build();
app.MapControllers();
app.MapGet("/ping", () => "pong");
app.MapPost("/webhooks/stripe", (HttpRequest req) => Results.Ok());
app.MapGrpcService<PricingService>();
app.Run();
