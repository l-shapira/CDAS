using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

namespace Shop.Net;

public class Clients
{
    public HttpClient Insecure()
    {
        var handler = new System.Net.Http.HttpClientHandler();
        handler.ServerCertificateCustomValidationCallback = (msg, cert, chain, errors) => true;
        return new HttpClient(handler);
    }

    public void Global()
    {
        System.Net.ServicePointManager.ServerCertificateValidationCallback += (s, c, ch, e) => { return true; };
    }

    public HttpClient Dangerous() =>
        new HttpClient(new System.Net.Http.HttpClientHandler { ServerCertificateCustomValidationCallback = System.Net.Http.HttpClientHandler.DangerousAcceptAnyServerCertificateValidator });

    public HttpClient Named()
    {
        var h = new System.Net.Http.HttpClientHandler { ServerCertificateCustomValidationCallback = AcceptAll };
        return new HttpClient(h);
    }

    private static bool AcceptAll(HttpRequestMessage m, X509Certificate2? c, X509Chain? ch, SslPolicyErrors e) => true;

    public HttpClient Checked()
    {
        var h = new System.Net.Http.HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => e == SslPolicyErrors.None;
        return new HttpClient(h);
    }

    public HttpClient Unknown(Func<HttpRequestMessage, X509Certificate2?, X509Chain?, SslPolicyErrors, bool> cb)
    {
        var h = new System.Net.Http.HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = cb;
        return new HttpClient(h);
    }
}
