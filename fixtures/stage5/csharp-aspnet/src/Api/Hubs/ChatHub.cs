using Microsoft.AspNetCore.SignalR;

namespace Shop.Hubs;

public class ChatHub : Hub
{
    public Task Send(string message) => Clients.All.SendAsync("recv", message);

    private Task Internal() => Task.CompletedTask;
}
