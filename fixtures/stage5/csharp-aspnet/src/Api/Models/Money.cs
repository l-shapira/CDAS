namespace Shop.Models;

public class Invoice
{
    public decimal Total { get; set; }
    public double Price;
    public float DiscountAmount { get; set; }
    public int Quantity { get; set; }
    public string Name { get; set; } = "";
    public bool IsPaid { get; set; }
    public long BalanceCents { get; set; }

    public Task<double> FeeAsync() => Task.FromResult(0.0);

    public void Charge(double amount, decimal fee, string memo)
    {
        var total = amount + (double)fee;
        double taxRate = 0.2;
        var refund = 1.5m;
    }
}

public record Payment(decimal Amount, double Fee);
