using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

[ApiController]
[Route("api/v1/[controller]")]
public abstract class BaseApiController : ControllerBase
{
    [HttpGet("health")]
    public IActionResult Health() => Ok();
}

public class CustomersController : BaseApiController
{
    [HttpGet]
    public IActionResult All() => Ok();
}

public class LegacyController : Controller
{
    public IActionResult Index() => View();

    [HttpPost]
    public IActionResult Save() => Ok();
}
