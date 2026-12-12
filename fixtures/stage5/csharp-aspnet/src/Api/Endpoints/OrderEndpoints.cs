namespace Shop.Endpoints;

public static class OrderEndpoints
{
    public static IEndpointRouteBuilder MapOrders(this IEndpointRouteBuilder app)
    {
        var g = app.MapGroup("/orders");
        g.MapGet("/", () => "list");
        g.MapDelete("/{id}", (int id) => Results.NoContent());
        return app;
    }
}
