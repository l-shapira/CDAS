using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

[ApiController]
[Route("api/[controller]")]
[Authorize]
public class OrdersController : ControllerBase
{
    private const string Prefix = "p";

    [HttpGet]
    public IActionResult List() => Ok();

    [HttpGet("{id:int}")]
    public IActionResult Get(int id) => Ok(id);

    [HttpPost]
    public IActionResult Create(decimal amount, double discount) => Ok(amount);

    [HttpPut("~/legacy/orders/{id}")]
    [AllowAnonymous]
    public IActionResult Replace(int id) => Ok(id);

    [HttpDelete("[action]/{id}")]
    public IActionResult Remove(int id) => Ok(id);

    [AcceptVerbs("GET", "HEAD", Route = "probe")]
    public IActionResult Probe() => Ok();

    [NonAction]
    public int Helper() => 1;

    [HttpGet(Routes.Computed)]
    public IActionResult Computed() => Ok();

    [HttpGet($"{Prefix}/dynamic")]
    public IActionResult Dynamic() => Ok();

    [HttpGet(Settings.Runtime)]
    public IActionResult Unknown() => Ok();
}

public static class Routes
{
    public const string Computed = "computed/{kind}";
}
