namespace Shop.Services;

public class PricingService : Pricing.PricingBase
{
    public override Task<PriceReply> GetPrice(PriceRequest request, ServerCallContext context) => Task.FromResult(new PriceReply());

    public void NotAnRpc() { }
}
