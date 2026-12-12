using System.Text;
using System.Text.Json;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace Cdas.Roslyn;

/*
 * CDAS Stage 5 syntax-only C# fact extractor.
 * Input (stdin, UTF-8 JSON): {"files":[{"path":"<root-relative posix>","text":"<source>"}]}
 * Output (stdout, UTF-8 JSON, schema cdas.csharp_facts.v1): facts, in a fixed order.
 *
 * What this is: Roslyn *parsing* of text handed in. What this is not: there is no Compilation, no SemanticModel, no
 * MSBuild, no restore, no analyzer or source generator, no file or network access. Every fact is therefore a syntactic
 * observation; anything that would need symbol binding is reported as a gap, never guessed.
 */

public sealed record InFile(string Path, string Text);
public sealed record Input(List<InFile> Files);

public sealed record FileFact(string Path, string Status, int ParseErrorCount, int? FirstErrorLine, bool ConditionalCompilation);
public sealed record HandlerFact(string Kind, string? Name, int? Line);
public sealed record EndpointFact(
  string Kind, string Framework, string Mechanism, string? Method, string? Path, string? RoutePath, string File, int Line, int Column,
  string Symbol, HandlerFact Handler, List<string> Middlewares, List<string> MountChain, string Status, List<string> Reasons);
public sealed record GapFact(string Kind, string File, int Line, int Column, string Detail);
public sealed record DeclFact(string File, int Line, int Column, string Symbol, string Leaf, string? DeclaredType, string Context, string MemberKind);
public sealed record InteropFact(string Kind, string File, int Line, int Column, string? Symbol, string Detail, string? Library, string? EntryPoint);
public sealed record RuleFact(string RuleId, string Status, string File, int Line, int Column, string? Symbol, string Message, string Evidence);
/// <summary>Stage 9c buffer-boundary site (syntax only): stackalloc size, Marshal.Copy, Slice/AsSpan/AsMemory bounds. ConstantBounds: every size/bound argument is a numeric constant expression.</summary>
public sealed record BoundaryFact(string Kind, string File, int Line, int Column, string Detail, bool ConstantBounds);
public sealed record Output(
  string Schema, string RoslynVersion, string LanguageVersion, List<FileFact> Files, List<EndpointFact> Endpoints,
  List<GapFact> Gaps, List<DeclFact> Declarations, List<InteropFact> Interop, List<RuleFact> Rules, List<BoundaryFact> Boundary);

internal sealed class ClassInfo
{
  public string Qualified = "";
  public string Simple = "";
  public List<(ClassDeclarationSyntax Node, string File)> Parts = new();
  public IEnumerable<ClassDeclarationSyntax> Nodes => Parts.Select(p => p.Node);
}

internal static class Program
{
  private static readonly JsonSerializerOptions Json = new()
  {
    PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
    WriteIndented = false,
  };

  public static int Main()
  {
    string raw;
    using (var stdin = Console.OpenStandardInput())
    using (var reader = new StreamReader(stdin, new UTF8Encoding(false)))
      raw = reader.ReadToEnd();
    Input? input;
    try { input = JsonSerializer.Deserialize<Input>(raw, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower }); }
    catch (JsonException e) { Console.Error.WriteLine($"cdas-roslyn: invalid input: {e.Message}"); return 2; }
    if (input?.Files is null) { Console.Error.WriteLine("cdas-roslyn: invalid input: files missing"); return 2; }

    var output = new Extractor(input.Files).Run();
    using var stdout = Console.OpenStandardOutput();
    stdout.Write(JsonSerializer.SerializeToUtf8Bytes(output, Json));
    return 0;
  }
}

internal sealed class Extractor
{
  private readonly List<InFile> _files;
  private readonly Dictionary<string, SyntaxTree> _trees = new(StringComparer.Ordinal);
  private readonly Dictionary<string, ClassInfo> _classes = new(StringComparer.Ordinal);
  private readonly Dictionary<string, List<ClassInfo>> _bySimple = new(StringComparer.Ordinal);
  private readonly Dictionary<string, List<string?>> _consts = new(StringComparer.Ordinal);
  private readonly List<EndpointFact> _endpoints = new();
  private readonly List<GapFact> _gaps = new();
  private readonly List<DeclFact> _decls = new();
  private readonly List<InteropFact> _interop = new();
  private readonly List<RuleFact> _rules = new();
  private readonly List<BoundaryFact> _boundary = new();
  private readonly Dictionary<string, List<(string File, InvocationExpressionSyntax Call)>> _callsByName = new(StringComparer.Ordinal);
  private bool _hasGlobalRegexTimeout;

  private static readonly string[] HttpVerbs = { "Get", "Post", "Put", "Delete", "Patch", "Head", "Options" };
  private static readonly HashSet<string> MinimalMethods = new() { "MapGet", "MapPost", "MapPut", "MapDelete", "MapPatch", "MapHead", "MapOptions", "MapMethods", "Map", "MapFallback" };
  private static readonly HashSet<string> BuilderParamTypes = new() { "IEndpointRouteBuilder", "WebApplication", "RouteGroupBuilder", "IApplicationBuilder" };
  private static readonly HashSet<string> ControllerBases = new() { "Controller", "ControllerBase", "ApiController" };
  private static readonly HashSet<string> ConventionalMappers = new()
  {
    "MapControllers", "MapDefaultControllerRoute", "MapControllerRoute", "MapAreaControllerRoute", "MapFallbackToController",
    "MapRazorPages", "MapBlazorHub", "MapFallbackToPage", "MapFallbackToFile", "MapFallbackToAreaController", "MapDynamicControllerRoute",
    "MapDynamicPageRoute", "MapHealthChecks", "MapReverseProxy", "MapRazorComponents", "MapStaticAssets",
  };
  private static readonly HashSet<string> ChainModifiers = new()
  {
    "RequireAuthorization", "AllowAnonymous", "RequireCors", "RequireRateLimiting", "RequireHost", "AddEndpointFilter", "AddEndpointFilterFactory",
    "DisableAntiforgery", "WithMetadata", "DisableRateLimiting", "RequireAuthorization",
  };

  public Extractor(List<InFile> files) { _files = files.OrderBy(f => f.Path, StringComparer.Ordinal).ToList(); }

  public Output Run()
  {
    _hasGlobalRegexTimeout = _files.Any(f => f.Text.Contains("REGEX_DEFAULT_MATCH_TIMEOUT"));
    var options = new CSharpParseOptions(LanguageVersion.Latest, DocumentationMode.None, SourceCodeKind.Regular);
    var fileFacts = new List<FileFact>();
    foreach (var f in _files)
    {
      var tree = CSharpSyntaxTree.ParseText(f.Text, options, path: f.Path);
      _trees[f.Path] = tree;
      var errors = tree.GetDiagnostics().Where(d => d.Severity == DiagnosticSeverity.Error).ToList();
      var root = tree.GetRoot();
      var conditional = root.DescendantTrivia(descendIntoTrivia: true).Any(t => t.IsKind(SyntaxKind.IfDirectiveTrivia));
      fileFacts.Add(new FileFact(f.Path, errors.Count == 0 ? "PARSED" : "PARSE_ERRORS", errors.Count,
        errors.Count == 0 ? null : errors.Min(d => d.Location.GetLineSpan().StartLinePosition.Line + 1), conditional));
    }
    foreach (var (path, tree) in _trees.OrderBy(t => t.Key, StringComparer.Ordinal)) Index(path, tree.GetRoot());
    foreach (var (path, tree) in _trees.OrderBy(t => t.Key, StringComparer.Ordinal)) Visit(path, tree.GetRoot());
    Controllers();
    return new Output("cdas.csharp_facts.v1", typeof(SyntaxNode).Assembly.GetName().Version?.ToString() ?? "unknown", LanguageVersion.Latest.ToDisplayString(),
      fileFacts, Ordered(_endpoints, e => $"{e.File}\u0000{e.Line:D8}\u0000{e.Column:D8}\u0000{e.Symbol}\u0000{e.Method}\u0000{e.Path}"),
      Ordered(_gaps, g => $"{g.File}\u0000{g.Line:D8}\u0000{g.Column:D8}\u0000{g.Kind}\u0000{g.Detail}"),
      Ordered(_decls, d => $"{d.File}\u0000{d.Line:D8}\u0000{d.Column:D8}\u0000{d.Symbol}"),
      Ordered(_interop, i => $"{i.File}\u0000{i.Line:D8}\u0000{i.Column:D8}\u0000{i.Kind}\u0000{i.Detail}"),
      Ordered(_rules, r => $"{r.File}\u0000{r.Line:D8}\u0000{r.Column:D8}\u0000{r.RuleId}\u0000{r.Message}"),
      Ordered(_boundary, b => $"{b.File}\u0000{b.Line:D8}\u0000{b.Column:D8}\u0000{b.Kind}\u0000{b.Detail}"));
  }

  private static List<T> Ordered<T>(IEnumerable<T> xs, Func<T, string> key) => xs.OrderBy(key, StringComparer.Ordinal).ToList();

  /// <summary>Numeric constant expression (literals, sizeof, casts, unary/binary operators over them). Named constants are not resolved.</summary>
  private static bool IsConstExpr(ExpressionSyntax e) => e switch
  {
    LiteralExpressionSyntax lit => lit.IsKind(SyntaxKind.NumericLiteralExpression),
    ParenthesizedExpressionSyntax p => IsConstExpr(p.Expression),
    PrefixUnaryExpressionSyntax u => IsConstExpr(u.Operand),
    BinaryExpressionSyntax b => IsConstExpr(b.Left) && IsConstExpr(b.Right),
    CastExpressionSyntax ce => IsConstExpr(ce.Expression),
    SizeOfExpressionSyntax => true,
    _ => false,
  };

  /* ------------------------------------------------------------------ indexing */

  private static string NamespaceOf(SyntaxNode n)
  {
    var parts = new List<string>();
    for (var p = n.Parent; p != null; p = p.Parent)
    {
      if (p is BaseNamespaceDeclarationSyntax ns) parts.Insert(0, ns.Name.ToString());
      else if (p is TypeDeclarationSyntax t) parts.Insert(0, t.Identifier.Text);
    }
    return string.Join(".", parts);
  }

  private void Index(string path, SyntaxNode root)
  {
    foreach (var c in root.DescendantNodes().OfType<ClassDeclarationSyntax>())
    {
      var ns = NamespaceOf(c);
      var q = ns.Length == 0 ? c.Identifier.Text : $"{ns}.{c.Identifier.Text}";
      if (!_classes.TryGetValue(q, out var info))
      {
        info = new ClassInfo { Qualified = q, Simple = c.Identifier.Text };
        _classes[q] = info;
        if (!_bySimple.TryGetValue(info.Simple, out var l)) _bySimple[info.Simple] = l = new List<ClassInfo>();
        l.Add(info);
      }
      info.Parts.Add((c, path));
      foreach (var field in c.Members.OfType<FieldDeclarationSyntax>().Where(f => f.Modifiers.Any(SyntaxKind.ConstKeyword)))
        foreach (var v in field.Declaration.Variables)
        {
          var val = v.Initializer is null ? null : StringOf(v.Initializer.Value, null, 0);
          AddConst($"{c.Identifier.Text}.{v.Identifier.Text}", val);
          AddConst(v.Identifier.Text, val);
        }
    }
    foreach (var inv in root.DescendantNodes().OfType<InvocationExpressionSyntax>())
    {
      var name = CalleeName(inv);
      if (name is null) continue;
      if (!_callsByName.TryGetValue(name, out var l)) _callsByName[name] = l = new List<(string, InvocationExpressionSyntax)>();
      l.Add((path, inv));
    }
  }

  private void AddConst(string key, string? value)
  {
    if (!_consts.TryGetValue(key, out var l)) _consts[key] = l = new List<string?>();
    l.Add(value);
  }

  /* ------------------------------------------------------------------ small syntax helpers */

  private static string? CalleeName(InvocationExpressionSyntax inv) => inv.Expression switch
  {
    MemberAccessExpressionSyntax m => m.Name.Identifier.Text,
    IdentifierNameSyntax i => i.Identifier.Text,
    MemberBindingExpressionSyntax b => b.Name.Identifier.Text,
    GenericNameSyntax g => g.Identifier.Text,
    _ => null,
  };

  private enum SelfCall { No, Yes, Maybe }

  // Whether a call named like the enclosing method targets that method syntactically: an unqualified call, 'this.' or
  // the containing type's own name is Yes; a local or parameter declared with the containing type's name is Maybe;
  // 'base.', fields, other types and other objects are No (a same-named method elsewhere is not recursion).
  private static SelfCall SelfReceiver(InvocationExpressionSyntax call, MethodDeclarationSyntax m)
  {
    var typeName = (m.Parent as BaseTypeDeclarationSyntax)?.Identifier.Text;
    switch (call.Expression)
    {
      case IdentifierNameSyntax or GenericNameSyntax: return SelfCall.Yes;
      case MemberAccessExpressionSyntax ma:
        switch (ma.Expression)
        {
          case ThisExpressionSyntax: return SelfCall.Yes;
          case IdentifierNameSyntax id when typeName != null && id.Identifier.Text == typeName: return SelfCall.Yes;
          case IdentifierNameSyntax id when typeName != null:
          {
            var name = id.Identifier.Text;
            var declared = m.ParameterList.Parameters.Where(p => p.Identifier.Text == name).Select(p => p.Type)
              .Concat((m.Body?.DescendantNodes() ?? Enumerable.Empty<SyntaxNode>()).OfType<VariableDeclarationSyntax>()
                .Where(v => v.Variables.Any(x => x.Identifier.Text == name)).Select(v => v.Type))
              .FirstOrDefault();
            var t = declared is NullableTypeSyntax nt ? nt.ElementType : declared;
            return t is IdentifierNameSyntax tn && tn.Identifier.Text == typeName ? SelfCall.Maybe : SelfCall.No;
          }
          default: return SelfCall.No;
        }
      default: return SelfCall.No;
    }
  }

  // Whether a method's parameter list accepts this many positional arguments.
  private static bool ArgsFit(MethodDeclarationSyntax m, int count)
  {
    var ps = m.ParameterList.Parameters;
    if (ps.Any(p => p.Modifiers.Any(SyntaxKind.ParamsKeyword))) return count >= ps.Count - 1;
    var required = ps.Count(p => p.Default == null && !p.Modifiers.Any(SyntaxKind.ThisKeyword));
    var total = ps.Count(p => !p.Modifiers.Any(SyntaxKind.ThisKeyword));
    return count >= required && count <= total;
  }

  private static (int Line, int Column) Pos(SyntaxNode n)
  {
    var p = n.GetLocation().GetLineSpan().StartLinePosition;
    return (p.Line + 1, p.Character + 1);
  }

  private static string SimpleTypeName(TypeSyntax t) => t switch
  {
    IdentifierNameSyntax i => i.Identifier.Text,
    GenericNameSyntax g => g.Identifier.Text,
    QualifiedNameSyntax q => SimpleTypeName(q.Right),
    AliasQualifiedNameSyntax a => SimpleTypeName(a.Name),
    NullableTypeSyntax n => SimpleTypeName(n.ElementType),
    _ => t.ToString(),
  };

  private static string AttrName(AttributeSyntax a)
  {
    var n = a.Name switch { QualifiedNameSyntax q => q.Right.Identifier.Text, SimpleNameSyntax s => s.Identifier.Text, _ => a.Name.ToString() };
    return n.EndsWith("Attribute", StringComparison.Ordinal) && n.Length > 9 ? n[..^9] : n;
  }

  private static IEnumerable<AttributeSyntax> Attrs(SyntaxList<AttributeListSyntax> lists) => lists.SelectMany(l => l.Attributes);

  private static IEnumerable<ExpressionSyntax> PositionalArgs(AttributeSyntax a) =>
    a.ArgumentList?.Arguments.Where(x => x.NameEquals is null && x.NameColon is null).Select(x => x.Expression) ?? Enumerable.Empty<ExpressionSyntax>();

  private static ExpressionSyntax? NamedArg(AttributeSyntax a, string name) =>
    a.ArgumentList?.Arguments.FirstOrDefault(x => x.NameEquals?.Name.Identifier.Text == name)?.Expression;

  private static string Short(SyntaxNode n)
  {
    var t = string.Join(" ", n.ToString().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
    return t.Length > 160 ? t[..157] + "..." : t;
  }

  /// <summary>String value of a literal, a fold of literals, an interpolated string without holes, or a unique const; null otherwise.</summary>
  private string? StringOf(ExpressionSyntax e, string? classCtx, int depth)
  {
    if (depth > 6) return null;
    switch (e)
    {
      case ParenthesizedExpressionSyntax p: return StringOf(p.Expression, classCtx, depth + 1);
      case LiteralExpressionSyntax l when l.IsKind(SyntaxKind.StringLiteralExpression): return l.Token.ValueText;
      case InterpolatedStringExpressionSyntax s when s.Contents.All(c => c is InterpolatedStringTextSyntax):
        return string.Concat(s.Contents.Cast<InterpolatedStringTextSyntax>().Select(c => c.TextToken.ValueText));
      case BinaryExpressionSyntax b when b.IsKind(SyntaxKind.AddExpression):
      {
        var l = StringOf(b.Left, classCtx, depth + 1);
        var r = StringOf(b.Right, classCtx, depth + 1);
        return l is null || r is null ? null : l + r;
      }
      case IdentifierNameSyntax id:
      {
        if (classCtx != null && _consts.TryGetValue($"{classCtx}.{id.Identifier.Text}", out var own) && own.Count == 1) return own[0];
        return _consts.TryGetValue(id.Identifier.Text, out var any) && any.Count == 1 ? any[0] : null;
      }
      case MemberAccessExpressionSyntax m when m.Expression is SimpleNameSyntax t:
        return _consts.TryGetValue($"{t.Identifier.Text}.{m.Name.Identifier.Text}", out var q) && q.Count == 1 ? q[0] : null;
      default: return null;
    }
  }

  /* ------------------------------------------------------------------ per-file visit */

  private void Visit(string path, SyntaxNode root)
  {
    Declarations(path, root);
    Interop(path, root);
    CertificateRules(path, root);
    CrashAndFileRules(path, root);
    foreach (var inv in root.DescendantNodes().OfType<InvocationExpressionSyntax>()) Invocation(path, inv);
  }


  /* ---- Minimal APIs, hubs, gRPC, conventional mappers, middleware ---- */

  private void Invocation(string path, InvocationExpressionSyntax inv)
  {
    var name = CalleeName(inv);
    if (name is null) return;
    var (line, col) = Pos(inv);
    var cls = EnclosingClassSimple(inv);

    if (name == "MapControllers") return; // attribute-routed actions are enumerated from the controller sources; convention-only actions are listed as INCONCLUSIVE endpoints
    if (ConventionalMappers.Contains(name))
    {
      var detail = name switch
      {
        "MapControllers" => "MapControllers(): attribute-routed controller actions are enumerated from source; actions without route attributes are reachable only by conventional routes",
        "MapDefaultControllerRoute" or "MapControllerRoute" or "MapAreaControllerRoute" or "MapDynamicControllerRoute" =>
          $"conventional route pattern ({Short(inv)}): the controller/action pairs it exposes are not enumerated",
        "MapRazorPages" => "Razor Pages routes derive from .cshtml file layout and @page directives; not enumerated",
        "MapBlazorHub" or "MapRazorComponents" => "Blazor routes derive from @page directives in components; not enumerated",
        "MapHealthChecks" => "health-check endpoint: path is the first argument; registered as an endpoint below when literal",
        _ => $"mapper {name}: the endpoints it exposes cannot be enumerated syntactically",
      };
      if (name != "MapHealthChecks") { _gaps.Add(new GapFact("conventional-route", path, line, col, detail)); return; }
    }

    if (name is "MapHub" && inv.Expression is MemberAccessExpressionSyntax { Name: GenericNameSyntax hubName })
    {
      var hubType = SimpleTypeName(hubName.TypeArgumentList.Arguments[0]);
      var route = FirstStringArg(inv, cls);
      var rc = ReceiverPrefix(inv, path);
      var (prefix, prefixGaps, mount) = (rc.Prefix, rc.Gaps, rc.Mount);
      var reasons = new List<string> { "SignalR hub mapping (syntactic: receiver type not resolved)" };
      reasons.AddRange(prefixGaps);
      var full = route is null ? null : Join(prefix, route);
      if (route is null) reasons.Add("hub path is not a string literal or unique constant");
      _endpoints.Add(new EndpointFact("websocket", "signalr", "MapHub", "ANY", full, route, path, line, col, $"MapHub<{hubType}>",
        new HandlerFact("function", hubType, null), Modifiers(inv).Concat(rc.Mods).ToList(), mount, route is null || prefixGaps.Count > 0 ? "INCONCLUSIVE" : "CLASSIFIED", reasons));
      HubMethods(hubType, full, path, line, col);
      return;
    }

    if (name is "MapGrpcService" && inv.Expression is MemberAccessExpressionSyntax { Name: GenericNameSyntax gname })
    {
      GrpcService(path, inv, SimpleTypeName(gname.TypeArgumentList.Arguments[0]), line, col);
      return;
    }

    if (name is "MapHealthChecks" or "MapGet" or "MapPost" or "MapPut" or "MapDelete" or "MapPatch" or "MapHead" or "MapOptions" or "MapMethods" or "Map" or "MapFallback")
    {
      if (!MinimalMethods.Contains(name) && name != "MapHealthChecks") return;
      MinimalEndpoint(path, inv, name, cls, line, col);
      return;
    }

    if (name is "MapWhen" or "UseWhen")
    {
      _gaps.Add(new GapFact("middleware-branch", path, line, col, $"{name}(predicate, ...): request branches chosen by a runtime predicate; the routes served inside are not enumerated"));
    }
    else if (name is "Use" or "UseMiddleware" || (name == "Run" && inv.ArgumentList.Arguments.Count > 0))
    {
      if (inv.Expression is MemberAccessExpressionSyntax || inv.Expression is MemberBindingExpressionSyntax)
        _gaps.Add(new GapFact("middleware", path, line, col, $"{name}: custom request-pipeline code ({Short(inv)}) can serve or short-circuit requests; its behaviour is not analyzed"));
    }
    else if (name is "UseEndpoints")
    {
      _gaps.Add(new GapFact("endpoint-configuration", path, line, col, "UseEndpoints(...): endpoints registered inside the callback are enumerated individually where their syntax is recognized"));
    }
  }

  private string? FirstStringArg(InvocationExpressionSyntax inv, string? cls)
  {
    var a = inv.ArgumentList.Arguments.FirstOrDefault();
    return a is null ? null : StringOf(a.Expression, cls, 0);
  }

  private static string? EnclosingClassSimple(SyntaxNode n) => n.Ancestors().OfType<TypeDeclarationSyntax>().FirstOrDefault()?.Identifier.Text;

  private static string Join(string? prefix, string? tail)
  {
    var parts = new[] { prefix ?? "", tail ?? "" }.SelectMany(s => s.Split('/', StringSplitOptions.RemoveEmptyEntries));
    return "/" + string.Join("/", parts);
  }

  /// <summary>Walk the receiver chain of a Map* call for MapGroup prefixes, following local group variables.</summary>
  private sealed record Recv(string Prefix, List<string> Gaps, List<string> Mount, string? Root, List<string> Mods);

  private Recv ReceiverPrefix(InvocationExpressionSyntax inv, string path)
  {
    var gaps = new List<string>();
    var mount = new List<string>();
    var prefixes = new List<string>();
    var mods = new List<string>();
    string? root = null;
    ExpressionSyntax? recv = (inv.Expression as MemberAccessExpressionSyntax)?.Expression;
    var guard = 0;
    while (recv != null && guard++ < 12)
    {
      switch (recv)
      {
        case InvocationExpressionSyntax call when call.Expression is MemberAccessExpressionSyntax ma:
          if (ma.Name.Identifier.Text == "MapGroup")
          {
            var p = FirstStringArg(call, EnclosingClassSimple(call));
            if (p is null) { gaps.Add($"MapGroup prefix is not a string literal or unique constant ({Short(call)})"); }
            else { prefixes.Insert(0, p); mount.Insert(0, $"MapGroup(\"{p}\") at line {Pos(call).Line}"); }
          }
          else if (ChainModifiers.Contains(ma.Name.Identifier.Text)) mods.Add("group:" + ma.Name.Identifier.Text + "(...)");
          recv = ma.Expression;
          continue;
        case IdentifierNameSyntax id:
        {
          root = id.Identifier.Text;
          var decl = FindLocalInitializer(id);
          if (decl is null) return Done();
          recv = decl;
          continue;
        }
        default: return Done();
      }
    }
    return Done();

    Recv Done() => new(string.Join("/", prefixes), gaps, mount, root, mods);
  }

  /// <summary>Initializer of the single local variable or field of that name visible from the identifier; null when absent/ambiguous/a parameter.</summary>
  private static ExpressionSyntax? FindLocalInitializer(IdentifierNameSyntax id)
  {
    SyntaxNode scope = id.Ancestors().FirstOrDefault(a => a is BaseMethodDeclarationSyntax or LocalFunctionStatementSyntax) ?? id.SyntaxTree.GetRoot();
    var hits = scope.DescendantNodes().OfType<VariableDeclaratorSyntax>().Where(v => v.Identifier.Text == id.Identifier.Text && v.Initializer != null).ToList();
    if (scope is BaseMethodDeclarationSyntax m && m.ParameterList.Parameters.Any(p => p.Identifier.Text == id.Identifier.Text)) return null;
    return hits.Count == 1 ? hits[0].Initializer!.Value : null;
  }

  private List<string> Modifiers(InvocationExpressionSyntax inv)
  {
    // Walk outward: `app.MapGet(...).RequireAuthorization().WithName("x")`.
    var mods = new List<string>();
    SyntaxNode? cur = inv;
    while (cur?.Parent is MemberAccessExpressionSyntax ma && ma.Parent is InvocationExpressionSyntax outer && ma.Expression == cur)
    {
      var n = ma.Name.Identifier.Text;
      if (ChainModifiers.Contains(n) || n.StartsWith("With", StringComparison.Ordinal) || n.StartsWith("Produces", StringComparison.Ordinal) || n == "WithTags")
        mods.Add(Short(outer).Substring(Math.Max(0, Short(outer).LastIndexOf("." + n, StringComparison.Ordinal) + 1)));
      cur = outer;
    }
    return mods;
  }

  private void MinimalEndpoint(string path, InvocationExpressionSyntax inv, string name, string? cls, int line, int col)
  {
    var args = inv.ArgumentList.Arguments;
    var reasons = new List<string> { "syntactic: the receiver's type is not resolved (no semantic model)" };
    string? method = name switch
    {
      "MapGet" => "GET", "MapPost" => "POST", "MapPut" => "PUT", "MapDelete" => "DELETE", "MapPatch" => "PATCH", "MapHead" => "HEAD", "MapOptions" => "OPTIONS",
      "MapFallback" => "ANY", "Map" => "ANY", _ => null,
    };
    // Map("/p", ...) on an IApplicationBuilder is a middleware branch, on an endpoint route builder an any-method route.
    if (name == "MapMethods")
    {
      var verbs = args.Count > 1 ? args[1].Expression : null;
      var names = verbs is null ? new List<string>() : verbs.DescendantNodesAndSelf().OfType<LiteralExpressionSyntax>().Where(l => l.IsKind(SyntaxKind.StringLiteralExpression)).Select(l => l.Token.ValueText.ToUpperInvariant()).ToList();
      method = names.Count == 0 ? null : string.Join(",", names.OrderBy(x => x, StringComparer.Ordinal));
      if (method is null) reasons.Add("HTTP methods of MapMethods are not literal strings");
    }
    if (name == "MapHealthChecks") { method = "GET"; }
    var routeArg = args.Count > 0 ? args[0] : null;
    string? route = name == "MapFallback" && (args.Count == 0 || args[0].Expression is not LiteralExpressionSyntax) ? "{*path:nonfile}" : routeArg is null ? null : StringOf(routeArg.Expression, cls, 0);
    if (name == "MapFallback" && route == "{*path:nonfile}") reasons.Add("fallback route: matches any otherwise-unmatched path");
    if (route is null && name != "MapFallback") reasons.Add("route template is not a string literal or unique constant");
    // Distinguish the common non-endpoint `Map(...)` collisions: Select(...).Map, dictionary-like APIs need a delegate/handler argument.
    var handlerArg = name == "MapMethods" ? (args.Count > 2 ? args[2].Expression : null) : name == "MapHealthChecks" ? null : (args.Count > 1 ? args[1].Expression : null);
    if (name != "MapHealthChecks" && name != "MapFallback" && handlerArg is null && name == "Map")
      return; // `Map("x")` without a handler: not a route registration shape CDAS recognizes
    var rcv = ReceiverPrefix(inv, path);
    var (prefix, prefixGaps, mount) = (rcv.Prefix, rcv.Gaps, rcv.Mount);
    reasons.AddRange(prefixGaps);
    var extMount = ExtensionMethodMount(inv, rcv.Root, ref prefix, reasons, mount);
    var full = route is null ? null : Join(prefix, route);
    var handler = HandlerOf(handlerArg, cls);
    var framework = name == "Map" ? "aspnetcore-map" : name == "MapHealthChecks" ? "aspnetcore-healthchecks" : "aspnetcore-minimal-api";
    if (name == "Map") reasons.Add("Map(path, ...) on an application builder branches the middleware pipeline; on an endpoint route builder it registers an any-method endpoint");
    var status = route is null || prefixGaps.Count > 0 || extMount || name == "Map" ? "INCONCLUSIVE" : "CLASSIFIED";
    _endpoints.Add(new EndpointFact("http", framework, name, method, full, route, path, line, col, Short(inv).Split('(')[0],
      handler, Modifiers(inv).Concat(rcv.Mods).ToList(), mount, status, reasons));
  }

  private bool ExtensionMethodMount(InvocationExpressionSyntax inv, string? rootName, ref string prefix, List<string> reasons, List<string> mount)
  {
    // If this call sits inside `static void MapX(this IEndpointRouteBuilder app)` and the receiver is that parameter,
    // the effective prefix depends on every call site of MapX.
    var method = inv.Ancestors().OfType<MethodDeclarationSyntax>().FirstOrDefault();
    if (method is null || method.ParameterList.Parameters.Count == 0) return false;
    var first = method.ParameterList.Parameters[0];
    if (!first.Modifiers.Any(SyntaxKind.ThisKeyword)) return false;
    var typeName = first.Type is null ? "" : SimpleTypeName(first.Type);
    if (!BuilderParamTypes.Contains(typeName) && !typeName.Contains("Builder", StringComparison.Ordinal)) return false;
    if (rootName != first.Identifier.Text) return false;
    var sites = _callsByName.TryGetValue(method.Identifier.Text, out var l) ? l.Where(c => c.Call != inv).ToList() : new();
    mount.Add($"extension method {method.Identifier.Text} (declared line {Pos(method).Line})");
    if (sites.Count == 1)
    {
      var sr = ReceiverPrefix(sites[0].Call, sites[0].File);
      var (p, g, m) = (sr.Prefix, sr.Gaps, sr.Mount);
      if (g.Count == 0) { prefix = Join(p, prefix); mount.AddRange(m); mount.Add($"called at {sites[0].File}:{Pos(sites[0].Call).Line}"); return false; }
      reasons.AddRange(g);
      return true;
    }
    reasons.Add(sites.Count == 0
      ? $"extension method {method.Identifier.Text} has no call site in the analyzed sources: its mount prefix is unknown"
      : $"extension method {method.Identifier.Text} is called from {sites.Count} sites: its mount prefix is ambiguous");
    return true;
  }

  private HandlerFact HandlerOf(ExpressionSyntax? e, string? cls) => e switch
  {
    null => new HandlerFact("none", null, null),
    LambdaExpressionSyntax l => new HandlerFact("inline", null, Pos(l).Line),
    AnonymousMethodExpressionSyntax a => new HandlerFact("inline", null, Pos(a).Line),
    IdentifierNameSyntax i => new HandlerFact("function", i.Identifier.Text, null),
    MemberAccessExpressionSyntax m => new HandlerFact("function", Short(m), null),
    _ => new HandlerFact("unresolved", Short(e), Pos(e).Line),
  };

  private void HubMethods(string hubType, string? hubPath, string file, int line, int col)
  {
    var info = ResolveClass(hubType, out var amb);
    if (info is null)
    {
      _gaps.Add(new GapFact("hub-unresolved", file, line, col, amb ? $"hub type '{hubType}' is declared more than once; its client-invokable methods are not enumerated" : $"hub type '{hubType}' is not declared in the analyzed sources; its client-invokable methods are not enumerated"));
      return;
    }
    foreach (var m in MethodsOf(info, false))
    {
      var (cl, cc) = Pos(m.Node);
      _endpoints.Add(new EndpointFact("websocket-message", "signalr", "Hub method", "ANY", hubPath is null ? null : $"{hubPath}#{m.Node.Identifier.Text}", m.Node.Identifier.Text,
        m.File, cl, cc, $"{info.Simple}.{m.Node.Identifier.Text}", new HandlerFact("function", m.Node.Identifier.Text, cl), new(), new() { $"hub {hubType} mapped at {file}:{line}" },
        "CLASSIFIED", new() { "public hub method invokable by connected clients (syntactic)" }));
    }
  }

  private void GrpcService(string path, InvocationExpressionSyntax inv, string serviceType, int line, int col)
  {
    var info = ResolveClass(serviceType, out var amb);
    if (info is null)
    {
      _endpoints.Add(new EndpointFact("rpc", "grpc-aspnetcore", "MapGrpcService", "ANY", null, null, path, line, col, $"MapGrpcService<{serviceType}>",
        new HandlerFact("unresolved", serviceType, null), Modifiers(inv), new(), "INCONCLUSIVE",
        new() { amb ? $"service type '{serviceType}' is declared more than once" : $"service type '{serviceType}' is not declared in the analyzed sources", "RPC methods are not enumerated" }));
      return;
    }
    // Generated base class `Pricing.PricingBase` names the proto service; the package comes from the .proto (not read here).
    var baseSyntax = info.Nodes.SelectMany(n => n.BaseList?.Types ?? default).Select(t => t.Type).FirstOrDefault();
    var svc = baseSyntax is QualifiedNameSyntax q ? SimpleTypeName(q.Left) : null;
    var ok = false;
    foreach (var m in MethodsOf(info, true).Where(x => x.Node.Modifiers.Any(SyntaxKind.OverrideKeyword)))
    {
      ok = true;
      var (cl, cc) = Pos(m.Node);
      var reasons = new List<string> { "RPC method: override of a generated gRPC base class (syntactic)" };
      if (svc is null) reasons.Add("the service name could not be read from the base class");
      reasons.Add("the proto package prefix is not applied (.proto files are inventoried, not joined to services here)");
      _endpoints.Add(new EndpointFact("rpc", "grpc-aspnetcore", "MapGrpcService", "POST", svc is null ? null : $"/{svc}/{m.Node.Identifier.Text}", m.Node.Identifier.Text,
        m.File, cl, cc, $"{info.Simple}.{m.Node.Identifier.Text}", new HandlerFact("function", m.Node.Identifier.Text, cl), new(),
        new() { $"MapGrpcService<{serviceType}> at {path}:{line}" }, svc is null ? "INCONCLUSIVE" : "CLASSIFIED", reasons));
    }
    if (!ok)
      _endpoints.Add(new EndpointFact("rpc", "grpc-aspnetcore", "MapGrpcService", "ANY", null, null, path, line, col, $"MapGrpcService<{serviceType}>",
        new HandlerFact("function", serviceType, null), Modifiers(inv), new(), "INCONCLUSIVE", new() { "no overridden RPC methods found in the service class" }));
  }

  /* ---- classes / controllers ---- */

  private ClassInfo? ResolveClass(string simple, out bool ambiguous)
  {
    ambiguous = false;
    if (!_bySimple.TryGetValue(simple, out var l)) return null;
    if (l.Count > 1) { ambiguous = true; return null; }
    return l[0];
  }

  private IEnumerable<(MethodDeclarationSyntax Node, string File)> MethodsOf(ClassInfo c, bool includeNonPublic)
  {
    foreach (var (node, file) in c.Parts)
      foreach (var m in node.Members.OfType<MethodDeclarationSyntax>())
      {
        if (m.Modifiers.Any(SyntaxKind.StaticKeyword)) continue;
        if (!includeNonPublic && !m.Modifiers.Any(SyntaxKind.PublicKeyword)) continue;
        if (includeNonPublic && !m.Modifiers.Any(SyntaxKind.PublicKeyword) && !m.Modifiers.Any(SyntaxKind.OverrideKeyword)) continue;
        yield return (m, file);
      }
  }

  private List<string> BaseNames(ClassInfo c) =>
    c.Nodes.SelectMany(n => n.BaseList?.Types ?? default).Select(t => SimpleTypeName(t.Type)).Distinct(StringComparer.Ordinal).ToList();

  /// <summary>The class chain from the class itself to its last resolvable base; the first element is the class.</summary>
  private (List<ClassInfo> Chain, List<string> Externals, List<string> Problems) Chain(ClassInfo c)
  {
    var chain = new List<ClassInfo> { c };
    var externals = new List<string>();
    var problems = new List<string>();
    var cur = c;
    for (var guard = 0; guard < 16; guard++)
    {
      var bases = BaseNames(cur).Where(b => !(b.Length > 1 && b[0] == 'I' && char.IsUpper(b[1]))).ToList(); // interfaces by naming convention
      if (bases.Count == 0) break;
      var b0 = bases[0];
      var next = ResolveClass(b0, out var amb);
      if (next is null)
      {
        if (amb) problems.Add($"base type '{b0}' is declared more than once; inherited routes and actions are not resolved");
        else externals.Add(b0);
        break;
      }
      if (chain.Contains(next)) { problems.Add($"inheritance cycle at '{b0}'"); break; }
      chain.Add(next);
      cur = next;
    }
    return (chain, externals, problems);
  }

  private void Controllers()
  {
    foreach (var c in _classes.Values.OrderBy(c => c.Qualified, StringComparer.Ordinal))
    {
      var (chain, externals, problems) = Chain(c);
      var attrs = chain.SelectMany(x => x.Nodes.SelectMany(n => Attrs(n.AttributeLists))).ToList();
      var own = c.Nodes.SelectMany(n => Attrs(n.AttributeLists)).Select(AttrName).ToHashSet(StringComparer.Ordinal);
      var abstractClass = c.Nodes.All(n => n.Modifiers.Any(SyntaxKind.AbstractKeyword));
      var fromBase = externals.Any(e => ControllerBases.Contains(e));
      var apiAttr = attrs.Any(a => AttrName(a) is "ApiController" or "Controller");
      var suffix = c.Simple.EndsWith("Controller", StringComparison.Ordinal) && c.Simple.Length > 10;
      if (own.Contains("NonController")) continue;
      if (!(fromBase || apiAttr || suffix)) continue;
      if (abstractClass) continue;
      var (cl, cc) = Pos(c.Nodes.First());
      var file = c.Parts[0].File;
      var classReasons = new List<string>();
      if (!fromBase && !apiAttr) classReasons.Add($"selected by the '*Controller' name suffix only; base type chain ends at {(externals.Count == 0 ? "no base" : $"'{externals[0]}'")}");
      classReasons.AddRange(problems);
      if (!fromBase && externals.Count > 0 && !ControllerBases.Contains(externals[0]) && apiAttr == false)
        classReasons.Add($"base type '{externals[0]}' is not a known MVC controller base");

      // Class-level routes: nearest class in the chain that declares any (RouteAttribute is inherited).
      var routeSources = chain.Select(x => x.Nodes.SelectMany(n => Attrs(n.AttributeLists)).Where(a => AttrName(a) is "Route" or "RoutePrefix").ToList()).FirstOrDefault(l => l.Count > 0) ?? new();
      var classTemplates = new List<(string? Template, string? Why)>();
      foreach (var a in routeSources)
      {
        var arg = PositionalArgs(a).FirstOrDefault();
        var v = arg is null ? "" : StringOf(arg, c.Simple, 0);
        classTemplates.Add(v is null ? (null, $"class route {Short(a)} is not a string literal or unique constant") : (v, null));
      }
      var area = chain.SelectMany(x => x.Nodes.SelectMany(n => Attrs(n.AttributeLists))).Where(a => AttrName(a) == "Area").Select(a => PositionalArgs(a).FirstOrDefault()).FirstOrDefault();
      var areaName = area is null ? null : StringOf(area, c.Simple, 0);
      var controllerName = c.Simple.EndsWith("Controller", StringComparison.Ordinal) && c.Simple.Length > 10 ? c.Simple[..^10] : c.Simple;
      var classAuth = ClassAuth(chain);

      var seen = new HashSet<string>(StringComparer.Ordinal);
      foreach (var klass in chain)
      {
        foreach (var (m, mfile) in MethodsOf(klass, false))
        {
          if (m.TypeParameterList != null) continue;
          var key = $"{m.Identifier.Text}/{m.ParameterList.Parameters.Count}";
          if (!seen.Add(key)) continue; // an override or hide in a more-derived class wins
          var mattrs = Attrs(m.AttributeLists).ToList();
          if (mattrs.Any(a => AttrName(a) == "NonAction")) continue;
          EmitAction(c, klass, m, mfile, mattrs, classTemplates, controllerName, areaName, classAuth, classReasons, apiAttr, fromBase, file, cl, cc);
        }
      }
    }
  }

  private static List<string> ClassAuth(List<ClassInfo> chain) =>
    chain.SelectMany(x => x.Nodes.SelectMany(n => Attrs(n.AttributeLists))).Where(a => AttrName(a) is "Authorize" or "AllowAnonymous" or "RequireHttps" or "ValidateAntiForgeryToken" or "IgnoreAntiforgeryToken" or "EnableRateLimiting" or "DisableRateLimiting" or "EnableCors" or "DisableCors")
      .Select(a => "class:" + Short(a)).Distinct(StringComparer.Ordinal).ToList();

  private void EmitAction(ClassInfo c, ClassInfo declaring, MethodDeclarationSyntax m, string mfile, List<AttributeSyntax> mattrs,
    List<(string? Template, string? Why)> classTemplates, string controllerName, string? areaName, List<string> classAuth, List<string> classReasons,
    bool apiAttr, bool fromBase, string classFile, int classLine, int classCol)
  {
    var (ml, mc) = Pos(m);
    var verbs = new List<(string Verb, string? Template, string? Why, bool HasTemplate)>();
    foreach (var a in mattrs)
    {
      var n = AttrName(a);
      if (n.StartsWith("Http", StringComparison.Ordinal) && HttpVerbs.Contains(n[4..], StringComparer.Ordinal))
      {
        var arg = PositionalArgs(a).FirstOrDefault() ?? NamedArg(a, "Template");
        if (arg is null) verbs.Add((n[4..].ToUpperInvariant(), null, null, false));
        else
        {
          var v = StringOf(arg, c.Simple, 0);
          verbs.Add((n[4..].ToUpperInvariant(), v, v is null ? $"{Short(a)}: template is not a string literal or unique constant" : null, true));
        }
      }
      else if (n == "AcceptVerbs")
      {
        var names = PositionalArgs(a).Select(x => StringOf(x, c.Simple, 0)).ToList();
        var tmpl = NamedArg(a, "Route");
        var tv = tmpl is null ? null : StringOf(tmpl, c.Simple, 0);
        foreach (var vname in names) verbs.Add((vname?.ToUpperInvariant() ?? "ANY", tv, null, tmpl != null));
        if (names.Count == 0) verbs.Add(("ANY", tv, "AcceptVerbs without literal methods", tmpl != null));
      }
    }
    var routes = mattrs.Where(a => AttrName(a) is "Route" or "HttpRoute").ToList();
    var routeTemplates = routes.Select(a => { var arg = PositionalArgs(a).FirstOrDefault(); return arg is null ? ("", (string?)null) : (StringOf(arg, c.Simple, 0), StringOf(arg, c.Simple, 0) is null ? $"{Short(a)}: template is not a string literal or unique constant" : null); }).ToList();

    var filters = mattrs.Where(a => AttrName(a) is "Authorize" or "AllowAnonymous" or "ValidateAntiForgeryToken" or "IgnoreAntiforgeryToken" or "EnableRateLimiting" or "DisableRateLimiting" or "EnableCors" or "DisableCors" or "RequireHttps" or "ServiceFilter" or "TypeFilter")
      .Select(a => "method:" + Short(a));
    var middlewares = classAuth.Concat(filters).ToList();

    var symbol = $"{c.Simple}.{m.Identifier.Text}";
    var mount = new List<string>();
    if (declaring != c) mount.Add($"action inherited from {declaring.Qualified}");
    var handler = new HandlerFact("function", symbol, ml);

    if (verbs.Count == 0 && routes.Count == 0)
    {
      // No routing attribute on the action: conventional routing may reach it.
      var reasons = new List<string>(classReasons)
      {
        apiAttr ? "[ApiController] requires attribute routing, but this action has no route attribute: it is not routable by attributes (conventional routing is not applied to [ApiController])"
                : "no HTTP-method or route attribute: reachable only through conventional routes (MapControllerRoute/MapDefaultControllerRoute patterns are not enumerated)",
      };
      _endpoints.Add(new EndpointFact("http", "aspnetcore-mvc", "conventional-action", null, null, null, mfile, ml, mc, symbol, handler, middlewares, mount, "INCONCLUSIVE", reasons));
      return;
    }

    // Verbs: attribute verbs; a bare [Route] with no verb attribute accepts any method.
    var verbList = verbs.Count > 0 ? verbs : new List<(string Verb, string? Template, string? Why, bool HasTemplate)> { ("ANY", null, null, false) };
    var combos = 0;
    foreach (var v in verbList)
    {
      // Template choice: the verb's own template, else a method [Route] template, else none.
      var templates = new List<(string? T, string? Why, bool Present)>();
      if (v.HasTemplate) templates.Add((v.Template, v.Why, true));
      else if (routeTemplates.Count > 0) templates.AddRange(routeTemplates.Select(r => (r.Item1, r.Item2, true)));
      else templates.Add(("", null, false));
      foreach (var t in templates)
      {
        var classes = classTemplates.Count == 0 ? new List<(string? Template, string? Why)> { ("", null) } : classTemplates;
        foreach (var ct in classes)
        {
          combos++;
          var reasons = new List<string>(classReasons);
          var unresolved = false;
          if (ct.Why != null) { reasons.Add(ct.Why); unresolved = true; }
          if (t.Why != null) { reasons.Add(t.Why); unresolved = true; }
          string? full = null;
          if (!unresolved)
          {
            var tmpl = t.T ?? "";
            var absolute = tmpl.StartsWith("/", StringComparison.Ordinal) || tmpl.StartsWith("~/", StringComparison.Ordinal);
            var joined = absolute ? tmpl.TrimStart('~') : Join(ct.Template, tmpl);
            full = SubstituteTokens(joined, controllerName, m.Identifier.Text, areaName, reasons);
            if (full.Length == 0) full = "/";
            if (!full.StartsWith("/", StringComparison.Ordinal)) full = "/" + full;
          }
          if (!t.Present && classTemplates.Count == 0 && verbs.Count > 0)
            reasons.Add("HTTP-method attribute without a template on a controller without [Route]: attribute-routed with an empty template (matches the application root)");
          var status = unresolved || full is null || (!t.Present && classTemplates.Count == 0 && verbs.Count == 0) || classReasons.Any(r => r.StartsWith("base type", StringComparison.Ordinal) || r.Contains("declared more than once", StringComparison.Ordinal)) ? "INCONCLUSIVE" : "CLASSIFIED";
          if (v.Verb == "ANY") reasons.Add("no HTTP-method attribute: the action accepts any method");
          _endpoints.Add(new EndpointFact("http", fromBase || apiAttr ? "aspnetcore-mvc" : "aspnetcore-mvc-suffix", "attribute-route", v.Verb, full,
            t.Present ? t.T : null, mfile, ml, mc, symbol, handler, middlewares, mount, status, reasons));
        }
      }
    }
  }

  private static string SubstituteTokens(string path, string controller, string action, string? area, List<string> reasons)
  {
    var s = path.Replace("[controller]", controller, StringComparison.Ordinal).Replace("[action]", action, StringComparison.Ordinal);
    if (s.Contains("[area]", StringComparison.Ordinal))
    {
      if (area is null) reasons.Add("[area] token present but no literal [Area] attribute was found");
      else s = s.Replace("[area]", area, StringComparison.Ordinal);
    }
    return s;
  }

  /* ------------------------------------------------------------------ declarations (§34.9 inventory input) */

  private void Declarations(string path, SyntaxNode root)
  {
    void Add(SyntaxNode n, string symbol, string leaf, TypeSyntax? type, string ctx, string kind)
    {
      var (l, c) = Pos(n);
      string? t = null;
      var cx = ctx;
      if (type is not null)
      {
        if (type is IdentifierNameSyntax { IsVar: true }) cx += " (implicitly typed 'var': type not inferred without a semantic model)";
        else t = string.Join(" ", type.ToString().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
      }
      _decls.Add(new DeclFact(path, l, c, symbol, leaf, t, cx, kind));
    }

    string TypePath(SyntaxNode n)
    {
      var parts = new List<string>();
      for (var p = n.Parent; p != null; p = p.Parent) if (p is TypeDeclarationSyntax t) parts.Insert(0, t.Identifier.Text);
      return string.Join(".", parts);
    }
    string? Member(SyntaxNode n)
    {
      for (var p = n.Parent; p != null; p = p.Parent)
        switch (p)
        {
          case MethodDeclarationSyntax m: return m.Identifier.Text;
          case ConstructorDeclarationSyntax c: return "constructor";
          case LocalFunctionStatementSyntax lf: return lf.Identifier.Text;
          case AccessorDeclarationSyntax: continue;
          case PropertyDeclarationSyntax pr: return pr.Identifier.Text;
          case OperatorDeclarationSyntax: return "operator";
        }
      return null;
    }

    foreach (var n in root.DescendantNodes())
    {
      switch (n)
      {
        case PropertyDeclarationSyntax p:
          Add(p, $"{TypePath(p)}.{p.Identifier.Text}", p.Identifier.Text, p.Type, $"property of {TypePath(p)}", "property");
          break;
        case FieldDeclarationSyntax f:
          foreach (var v in f.Declaration.Variables)
            Add(v, $"{TypePath(f)}.{v.Identifier.Text}", v.Identifier.Text, f.Declaration.Type, $"field of {TypePath(f)}", "field");
          break;
        case ParameterSyntax prm when prm.Parent?.Parent is BaseMethodDeclarationSyntax bm && prm.Type is not null:
        {
          var owner = bm switch
          {
            MethodDeclarationSyntax md => $"{TypePath(bm)}.{md.Identifier.Text}",
            ConstructorDeclarationSyntax => $"{TypePath(bm)}.constructor",
            _ => $"{TypePath(bm)}.(member)",
          };
          Add(prm, $"{owner}({prm.Identifier.Text})", prm.Identifier.Text, prm.Type, $"parameter of {owner}", "parameter");
          break;
        }
        case ParameterSyntax rp when rp.Parent?.Parent is RecordDeclarationSyntax rec && rp.Type is not null:
          Add(rp, $"{TypePath(rec)}.{rec.Identifier.Text}.{rp.Identifier.Text}".TrimStart('.'), rp.Identifier.Text, rp.Type, $"positional member of record {rec.Identifier.Text}", "record-parameter");
          break;
        case VariableDeclaratorSyntax vd when vd.Parent is VariableDeclarationSyntax vdecl && vdecl.Parent is LocalDeclarationStatementSyntax:
        {
          var member = Member(vd);
          var owner = TypePath(vd);
          var sym = member is null
            ? vd.Identifier.Text
            : (owner.Length == 0 ? member : $"{owner}.{member}") + "/" + vd.Identifier.Text;
          Add(vd, sym, vd.Identifier.Text, vdecl.Type, member is null ? "top-level statement local" : $"local of {(owner.Length == 0 ? member : $"{owner}.{member}")}", "local");
          break;
        }
      }
    }
  }

  /* ------------------------------------------------------------------ P/Invoke, interop, unsafe */

  private void Interop(string path, SyntaxNode root)
  {
    foreach (var n in root.DescendantNodes())
    {
      var (l, c) = Pos(n);
      switch (n)
      {
        case MethodDeclarationSyntax m:
        {
          var attrs = Attrs(m.AttributeLists).ToList();
          var di = attrs.FirstOrDefault(a => AttrName(a) is "DllImport" or "LibraryImport");
          var sym = $"{TypePath2(m)}.{m.Identifier.Text}";
          if (di != null)
          {
            var lib = PositionalArgs(di).Select(x => StringOf(x, null, 0)).FirstOrDefault();
            var entryExpr = NamedArg(di, "EntryPoint");
            var entry = entryExpr is null ? null : StringOf(entryExpr, null, 0);
            _interop.Add(new InteropFact(AttrName(di) == "DllImport" ? "dllimport" : "libraryimport", path, l, c, sym,
              Short(di), lib, entry ?? (entryExpr is null ? m.Identifier.Text : null)));
          }
          else if (m.Modifiers.Any(SyntaxKind.ExternKeyword))
          {
            _interop.Add(new InteropFact("extern-method", path, l, c, sym, "extern method without DllImport/LibraryImport (implemented elsewhere: runtime, C++/CLI or a linked assembly)", null, null));
          }
          foreach (var a in attrs.Where(a => AttrName(a) is "UnmanagedCallersOnly" or "UnmanagedFunctionPointer"))
            _interop.Add(new InteropFact("unmanaged-callable", path, Pos(a).Line, Pos(a).Column, sym, Short(a), null, null));
          if (m.Modifiers.Any(SyntaxKind.UnsafeKeyword))
            _interop.Add(new InteropFact("unsafe-method", path, l, c, sym, "unsafe method", null, null));
          break;
        }
        case PointerTypeSyntax pt when pt.Parent is not FunctionPointerParameterSyntax:
          _interop.Add(new InteropFact("pointer-type", path, l, c, null, Short(pt), null, null));
          break;
        case TypeDeclarationSyntax td when td.Modifiers.Any(SyntaxKind.UnsafeKeyword):
          _interop.Add(new InteropFact("unsafe-type", path, l, c, td.Identifier.Text, "unsafe type declaration", null, null));
          break;
        case FunctionPointerTypeSyntax fp:
          _interop.Add(new InteropFact("function-pointer", path, l, c, null, Short(fp), null, null));
          break;
        case UnsafeStatementSyntax:
          _interop.Add(new InteropFact("unsafe-block", path, l, c, null, "unsafe { } block", null, null));
          break;
        case FixedStatementSyntax:
          _interop.Add(new InteropFact("fixed-statement", path, l, c, null, "fixed statement (pinned pointer)", null, null));
          break;
        case StackAllocArrayCreationExpressionSyntax or ImplicitStackAllocArrayCreationExpressionSyntax:
        {
          _interop.Add(new InteropFact("stackalloc", path, l, c, null, "stackalloc", null, null));
          // size: explicit rank size, else the initializer fixes it (constant)
          var sizes = n is StackAllocArrayCreationExpressionSyntax sa && sa.Type is ArrayTypeSyntax at
            ? at.RankSpecifiers.SelectMany(r => r.Sizes).Where(x => x is not OmittedArraySizeExpressionSyntax).ToList() : new List<ExpressionSyntax>();
          _boundary.Add(new BoundaryFact("stackalloc", path, l, c, Short(n), sizes.All(IsConstExpr)));
          break;
        }
        case InvocationExpressionSyntax inv:
        {
          var name = inv.Expression switch { MemberAccessExpressionSyntax ma => ma.Name.Identifier.Text, IdentifierNameSyntax i => i.Identifier.Text, _ => null };
          if (name == "Copy" && inv.Expression is MemberAccessExpressionSyntax mc && mc.Expression.ToString().EndsWith("Marshal", StringComparison.Ordinal))
            _boundary.Add(new BoundaryFact("marshal-copy", path, l, c, Short(inv), false));
          if (name is "Slice" or "AsSpan" or "AsMemory" && inv.Expression is MemberAccessExpressionSyntax && inv.ArgumentList.Arguments.Count > 0)
            _boundary.Add(new BoundaryFact(name == "Slice" ? "slice" : "as-span", path, l, c, Short(inv), inv.ArgumentList.Arguments.All(a => IsConstExpr(a.Expression))));
          if (name is "GetDelegateForFunctionPointer" or "GetFunctionPointerForDelegate" or "AllocHGlobal" or "FreeHGlobal" or "PtrToStructure" or "StructureToPtr"
              or "LoadLibrary" or "GetProcAddress" or "Load" or "TryLoad" or "GetExport" or "TryGetExport" or "SetDllImportResolver" or "AllocCoTaskMem")
          {
            var qual = inv.Expression is MemberAccessExpressionSyntax mm ? mm.Expression.ToString() : "";
            var relevant = name is "Load" or "TryLoad" or "GetExport" or "TryGetExport" ? qual.EndsWith("NativeLibrary", StringComparison.Ordinal) : true;
            if (relevant && (qual.EndsWith("Marshal", StringComparison.Ordinal) || qual.EndsWith("NativeLibrary", StringComparison.Ordinal) || name is "LoadLibrary" or "GetProcAddress"))
              _interop.Add(new InteropFact("native-call", path, l, c, null, Short(inv), null, null));
          }
          break;
        }
        case ClassDeclarationSyntax cd when Attrs(cd.AttributeLists).Any(a => AttrName(a) is "ComImport" or "ComVisible" or "Guid" or "InterfaceType"):
          _interop.Add(new InteropFact("com", path, l, c, cd.Identifier.Text, "COM-related attributes on class", null, null));
          break;
        case StructDeclarationSyntax sd when Attrs(sd.AttributeLists).Any(a => AttrName(a) == "StructLayout"):
          _interop.Add(new InteropFact("struct-layout", path, l, c, sd.Identifier.Text, Short(Attrs(sd.AttributeLists).First(a => AttrName(a) == "StructLayout")), null, null));
          break;
      }
    }
  }

  private static string TypePath2(SyntaxNode n)
  {
    var parts = new List<string>();
    for (var p = n.Parent; p != null; p = p.Parent) if (p is TypeDeclarationSyntax t) parts.Insert(0, t.Identifier.Text);
    return string.Join(".", parts);
  }

  /* ------------------------------------------------------------------ CDAS-CS-CERT-VALIDATION-BYPASS (syntactic) */

  // Property names alone are never proof of framework behavior (a custom type may declare the same name). A FAIL needs
  // the receiver to be established syntactically as a well-known framework type that the analyzed sources neither
  // declare nor alias AND that is written with its exact framework namespace (System.Net.Http.HttpClientHandler,
  // global::System.Net.ServicePointManager, ...); an unqualified name is never established. Anything else is NOT_PERFORMED. No semantic model: a framework-named type declared in a
  // referenced assembly cannot be seen and remains a stated limit of this rule.
  private static readonly Dictionary<string, string[]> CertCallbackProps = new(StringComparer.Ordinal)
  {
    ["HttpClientHandler"] = new[] { "ServerCertificateCustomValidationCallback" },
    ["WinHttpHandler"] = new[] { "ServerCertificateValidationCallback" },
    ["ServicePointManager"] = new[] { "ServerCertificateValidationCallback" },
    ["SslClientAuthenticationOptions"] = new[] { "RemoteCertificateValidationCallback" },
    ["SslServerAuthenticationOptions"] = new[] { "RemoteCertificateValidationCallback" },
  };
  private static readonly HashSet<string> CertCallbackNames = new(CertCallbackProps.Values.SelectMany(v => v), StringComparer.Ordinal);
  // The only namespace each recognized framework type is accepted under when written qualified. A qualified name with
  // any other namespace (custom, aliased, partially qualified, or the wrong framework namespace) is not the framework type.
  private static readonly Dictionary<string, string> FrameworkTypeNamespace = new(StringComparer.Ordinal)
  {
    ["HttpClientHandler"] = "System.Net.Http",
    ["SocketsHttpHandler"] = "System.Net.Http",
    ["WinHttpHandler"] = "System.Net.Http",
    ["ServicePointManager"] = "System.Net",
    ["SslStream"] = "System.Net.Security",
    ["SslClientAuthenticationOptions"] = "System.Net.Security",
    ["SslServerAuthenticationOptions"] = "System.Net.Security",
    ["RemoteCertificateValidationCallback"] = "System.Net.Security",
  };

  private bool FrameworkNameOk(string name, string? ns)
  {
    if (!IsKnownFrameworkType(name) || UserTypeNames().Contains(name)) return false;
    // An unqualified name is never established: without a semantic model it may resolve to a type from a referenced
    // assembly or another using-imported namespace. Only the exact framework namespace qualifies a name.
    if (ns is null) return false;
    if (ns.StartsWith("global::", StringComparison.Ordinal)) ns = ns[8..];
    return FrameworkTypeNamespace.TryGetValue(name, out var expected) && ns == expected;
  }

  private HashSet<string>? _userTypeNames;
  /// <summary>Simple names of every type, delegate or enum declared in the analyzed sources, plus using-alias names.</summary>
  private HashSet<string> UserTypeNames()
  {
    if (_userTypeNames is not null) return _userTypeNames;
    var set = new HashSet<string>(StringComparer.Ordinal);
    foreach (var t in _trees.Values)
    {
      foreach (var n in t.GetRoot().DescendantNodes())
      {
        switch (n)
        {
          case BaseTypeDeclarationSyntax b: set.Add(b.Identifier.Text); break;
          case DelegateDeclarationSyntax d: set.Add(d.Identifier.Text); break;
          case UsingDirectiveSyntax u when u.Alias is not null: set.Add(u.Alias.Name.Identifier.Text); break;
        }
      }
    }
    return _userTypeNames = set;
  }

  private static bool IsKnownFrameworkType(string n) => CertCallbackProps.ContainsKey(n) || n is "SocketsHttpHandler" or "SslStream" or "RemoteCertificateValidationCallback";

  /// <summary>The framework type a type-position expression names (`HttpClientHandler`, `System.Net.Http.HttpClientHandler`), or null.</summary>
  private string? FrameworkTypeName(ExpressionSyntax e)
  {
    string name; string? ns = null;
    switch (e)
    {
      case IdentifierNameSyntax i: name = i.Identifier.Text; break;
      case MemberAccessExpressionSyntax m when m.Expression is IdentifierNameSyntax or MemberAccessExpressionSyntax:
        name = m.Name.Identifier.Text; ns = m.Expression.ToString(); break;
      default: return null;
    }
    return FrameworkNameOk(name, ns) ? name : null;
  }

  private string? FrameworkTypeName(TypeSyntax t)
  {
    while (t is NullableTypeSyntax nt) t = nt.ElementType;
    switch (t)
    {
      case IdentifierNameSyntax i: return FrameworkNameOk(i.Identifier.Text, null) ? i.Identifier.Text : null;
      case QualifiedNameSyntax { Right: IdentifierNameSyntax r } q: return FrameworkNameOk(r.Identifier.Text, q.Left.ToString()) ? r.Identifier.Text : null;
      default: return null; // includes `global::Name` (a global-namespace type, never the framework type)
    }
  }

  /// <summary>
  /// The framework type of a receiver expression, or null when it is not established syntactically. Variables resolve only
  /// through an explicit declared type or a `new T(...)` initializer; every same-named declaration in scope must agree.
  /// </summary>
  private string? ReceiverType(ExpressionSyntax recv, SyntaxNode at, int depth = 0)
  {
    if (depth > 4) return null;
    switch (recv)
    {
      case ParenthesizedExpressionSyntax p: return ReceiverType(p.Expression, at, depth + 1);
      case ObjectCreationExpressionSyntax oc: return FrameworkTypeName(oc.Type);
      case MemberAccessExpressionSyntax { Expression: ThisExpressionSyntax } tm: return VariableType(tm.Name.Identifier.Text, at);
      case MemberAccessExpressionSyntax m when m.Name.Identifier.Text == "SslOptions" && ReceiverType(m.Expression, at, depth + 1) == "SocketsHttpHandler":
        return "SslClientAuthenticationOptions";
      case IdentifierNameSyntax id:
        return FrameworkTypeName(id) ?? VariableType(id.Identifier.Text, at);
      case MemberAccessExpressionSyntax q:
        return FrameworkTypeName(q);
      default: return null;
    }
  }

  private string? VariableType(string name, SyntaxNode at)
  {
    var types = new HashSet<string?>(StringComparer.Ordinal);
    var found = false;
    void Take(TypeSyntax? declared, ExpressionSyntax? init)
    {
      found = true;
      var t = declared;
      if (t is null || t.IsVar) t = init is ObjectCreationExpressionSyntax oc ? oc.Type : null;
      types.Add(t is null ? null : FrameworkTypeName(t));
    }
    var member = at.AncestorsAndSelf().OfType<MemberDeclarationSyntax>().FirstOrDefault();
    if (member is not null)
      foreach (var n in member.DescendantNodesAndSelf())
      {
        switch (n)
        {
          case VariableDeclaratorSyntax v when v.Identifier.Text == name && v.Parent is VariableDeclarationSyntax vd: Take(vd.Type, v.Initializer?.Value); break;
          case ParameterSyntax p when p.Identifier.Text == name: Take(p.Type, null); break;
          case SingleVariableDesignationSyntax d when d.Identifier.Text == name: Take(null, null); break;
        }
      }
    var owner = at.AncestorsAndSelf().OfType<TypeDeclarationSyntax>().FirstOrDefault();
    if (owner is not null)
      foreach (var m in owner.Members)
      {
        switch (m)
        {
          case FieldDeclarationSyntax f:
            foreach (var v in f.Declaration.Variables) if (v.Identifier.Text == name) Take(f.Declaration.Type, v.Initializer?.Value);
            break;
          case PropertyDeclarationSyntax pr when pr.Identifier.Text == name: Take(pr.Type, pr.Initializer?.Value); break;
        }
      }
    if (!found || types.Count != 1) return null;
    return types.First();
  }

  /// <summary>The owner type of an assignment that sits in an object initializer (`new T { P = ... }`, `new T { SslOptions = { P = ... } }`).</summary>
  private string? InitializerOwnerType(AssignmentExpressionSyntax a)
  {
    if (a.Parent is not InitializerExpressionSyntax init) return null;
    switch (init.Parent)
    {
      case ObjectCreationExpressionSyntax oc: return FrameworkTypeName(oc.Type);
      case AssignmentExpressionSyntax { Left: IdentifierNameSyntax { Identifier.Text: "SslOptions" }, Parent: InitializerExpressionSyntax { Parent: ObjectCreationExpressionSyntax oc2 } }:
        return FrameworkTypeName(oc2.Type) == "SocketsHttpHandler" ? "SslClientAuthenticationOptions" : null;
      default: return null;
    }
  }

  private static bool IsDangerousAcceptAnyValidator(ExpressionSyntax expr)
  {
    while (expr is ParenthesizedExpressionSyntax p) expr = p.Expression;
    return expr switch
    {
      IdentifierNameSyntax i => i.Identifier.Text == "DangerousAcceptAnyServerCertificateValidator",
      MemberAccessExpressionSyntax m => m.Name.Identifier.Text == "DangerousAcceptAnyServerCertificateValidator",
      _ => false,
    };
  }

  private void CertificateRules(string path, SyntaxNode root)
  {
    const string Rule = "CDAS-CS-CERT-VALIDATION-BYPASS";
    foreach (var n in root.DescendantNodes())
    {
      if (n is AssignmentExpressionSyntax a && (a.IsKind(SyntaxKind.SimpleAssignmentExpression) || a.IsKind(SyntaxKind.AddAssignmentExpression)))
      {
        // X.<CallbackProperty> = <expr>; X.<CallbackProperty> += <expr>; or the same inside an object initializer.
        var prop = a.Left switch { MemberAccessExpressionSyntax m => m.Name.Identifier.Text, IdentifierNameSyntax i => i.Identifier.Text, _ => null };
        if (prop is null || !CertCallbackNames.Contains(prop)) continue;
        if (a.Right is LiteralExpressionSyntax lit && lit.IsKind(SyntaxKind.NullLiteralExpression)) continue;
        var recvType = a.Left is MemberAccessExpressionSyntax ma ? ReceiverType(ma.Expression, a) : InitializerOwnerType(a);
        bool receiverProven = recvType is not null && CertCallbackProps.TryGetValue(recvType, out var props) && props.Contains(prop);
        CheckCallbackExpr(path, a.Right, Rule, n, prop, receiverProven);
      }
      else if (n is ObjectCreationExpressionSyntax oc && SimpleTypeName(oc.Type) is "SslStream" or "RemoteCertificateValidationCallback")
      {
        var simple = SimpleTypeName(oc.Type);
        var args = oc.ArgumentList?.Arguments ?? default;
        // SslStream(inner, leaveInnerStreamOpen, userCertificateValidationCallback[, ...]); the delegate takes the callback as its only argument.
        var idx = simple == "SslStream" ? 2 : 0;
        if (args.Count <= idx) continue;
        bool receiverProven = FrameworkTypeName(oc.Type) is not null;
        CheckCallbackExpr(path, args[idx].Expression, Rule, oc, simple, receiverProven);
      }
    }
  }

  private void CheckCallbackExpr(string path, ExpressionSyntax value, string rule, SyntaxNode at, string targetName, bool receiverProven)
  {
    while (value is ParenthesizedExpressionSyntax p) value = p.Expression;
    var (l, c) = Pos(at);
    var ev = Short(at);
    const string Always = "certificate validation callback unconditionally returns true (accepts every certificate)";
    const string NotConst = "certificate validation callback is not a straight-line constant result (branches, throws, loops or other control flow are not evaluated syntactically)";
    const string BypassValidator = "certificate validation is disabled: the framework's accept-any validator is assigned as the server certificate validation callback";
    string unprovenMsg = at is ObjectCreationExpressionSyntax
      ? $"'{targetName}' is not established as the framework type (it is unqualified, so a referenced assembly or imported namespace may supply a type of that name; or it is declared or aliased in the analyzed sources, or qualified with a namespace other than the framework's): the callback is not evaluated"
      : $"'{targetName}' is assigned on a receiver whose framework type is not established syntactically (no semantic model; a custom or aliased type may use this name): the callback is not evaluated";

    if (IsDangerousAcceptAnyValidator(value))
    {
      if (receiverProven
          && at is AssignmentExpressionSyntax { Left: var left } asg
          && (left is MemberAccessExpressionSyntax lm ? lm.Name.Identifier.Text : (left as IdentifierNameSyntax)?.Identifier.Text) == "ServerCertificateCustomValidationCallback"
          && (left is MemberAccessExpressionSyntax lm2 ? ReceiverType(lm2.Expression, asg) : InitializerOwnerType(asg)) == "HttpClientHandler"
          && value is MemberAccessExpressionSyntax ma && ReceiverType(ma.Expression, ma) == "HttpClientHandler")
        _rules.Add(new RuleFact(rule, "FAIL", path, l, c, null, BypassValidator, ev));
      else
        _rules.Add(new RuleFact(rule, "FAIL", path, l, c, null,
          $"'{targetName}' was matched syntactically; receiver type was not resolved: {BypassValidator}", ev));
      return;
    }

    switch (value)
    {
      case LambdaExpressionSyntax or AnonymousMethodExpressionSyntax:
      {
        var body = value is LambdaExpressionSyntax lam ? (SyntaxNode)lam.Body : ((AnonymousMethodExpressionSyntax)value).Block;
        var ret = ConstantResult(body);
        if (ret == ConstResult.True)
        {
          string msg = receiverProven ? Always : $"'{targetName}' was matched syntactically; receiver type was not resolved: {Always}";
          _rules.Add(new RuleFact(rule, "FAIL", path, l, c, null, msg, ev));
        }
        else if (ret == ConstResult.Unknown)
        {
          _rules.Add(new RuleFact(rule, "NOT_PERFORMED", path, l, c, null, receiverProven ? NotConst : unprovenMsg, ev));
        }
        return; // ConstResult.False rejects every certificate: nothing to report
      }
      case IdentifierNameSyntax or MemberAccessExpressionSyntax:
      {
        if (!receiverProven)
        {
          _rules.Add(new RuleFact(rule, "NOT_PERFORMED", path, l, c, null, unprovenMsg, ev));
          return;
        }
        // A method group is resolved only when the syntax establishes which method it names: an unqualified name or
        // `this.Name` / `<EnclosingType>.Name` inside a non-partial type without a base list, where the enclosing
        // type declares exactly one method of that name and nothing local shadows it. Any other receiver (an
        // unresolved or external type, an instance, another source type) needs semantic resolution.
        var name = value is IdentifierNameSyntax i ? i.Identifier.Text : ((MemberAccessExpressionSyntax)value).Name.Identifier.Text;
        var owner = at.AncestorsAndSelf().OfType<TypeDeclarationSyntax>().FirstOrDefault();
        string? why = null;
        if (value is MemberAccessExpressionSyntax qa
            && !(qa.Expression is ThisExpressionSyntax || (qa.Expression is IdentifierNameSyntax rid && owner is not null && rid.Identifier.Text == owner.Identifier.Text)))
          why = $"callback '{qa}' has a receiver that the source syntax does not tie to the method found (an external, unresolved or other type may declare a method of the same name; needs semantic resolution)";
        else if (owner is null) why = $"callback '{name}' is not inside a type declaration";
        else if (owner.Modifiers.Any(SyntaxKind.PartialKeyword)) why = $"callback '{name}' is in a partial type, whose other parts are not tied to this one syntactically";
        else if (owner.BaseList is not null) why = $"callback '{name}' is in a type with a base list; an inherited method could be selected instead (needs semantic resolution)";
        else if (at.AncestorsAndSelf().OfType<MemberDeclarationSyntax>().FirstOrDefault() is { } scope
                 && scope.DescendantNodesAndSelf().Any(d =>
                      (d is LocalFunctionStatementSyntax lf && lf.Identifier.Text == name)
                      || (d is VariableDeclaratorSyntax vd && vd.Identifier.Text == name)
                      || (d is ParameterSyntax ps && ps.Identifier.Text == name)))
          why = $"callback '{name}' names a local function, local or parameter in this member, not a method resolved in the sources (needs semantic resolution)";
        var methods = why is not null ? new List<MethodDeclarationSyntax>()
          : owner!.Members.OfType<MethodDeclarationSyntax>().Where(m => m.Identifier.Text == name).ToList();
        if (why is not null)
        {
          _rules.Add(new RuleFact(rule, "NOT_PERFORMED", path, l, c, name, why, ev));
          return;
        }
        if (methods.Count == 1)
        {
          var body = methods[0].ExpressionBody?.Expression is { } eb ? (SyntaxNode)eb : methods[0].Body;
          var ret = body is null ? ConstResult.Unknown : ConstantResult(body);
          if (ret == ConstResult.True) { _rules.Add(new RuleFact(rule, "FAIL", path, l, c, name, $"certificate validation callback '{name}' unconditionally returns true (accepts every certificate)", ev)); return; }
          if (ret == ConstResult.False) return;
          _rules.Add(new RuleFact(rule, "NOT_PERFORMED", path, l, c, name, $"callback '{name}' is not a straight-line constant result; its decision logic is not evaluated syntactically", ev));
          return;
        }
        _rules.Add(new RuleFact(rule, "NOT_PERFORMED", path, l, c, name,
          methods.Count == 0 ? $"callback '{name}' is not declared in the analyzed sources (needs semantic resolution)" : $"callback '{name}' is declared {methods.Count} times (needs semantic resolution)", ev));
        return;
      }
      case LiteralExpressionSyntax lit when lit.IsKind(SyntaxKind.NullLiteralExpression):
        return;
      default:
        _rules.Add(new RuleFact(rule, "NOT_PERFORMED", path, l, c, null, receiverProven ? "certificate validation callback expression shape is not recognized syntactically" : unprovenMsg, ev));
        return;
    }
  }

  private enum ConstResult { True, False, Unknown }

  /// <summary>
  /// A callback body is a constant result only when it is a boolean literal, or a block holding exactly one
  /// `return true|false;`. Anything else (invocations that may throw, declarations, branches, loops, throws) is Unknown.
  /// </summary>
  private static ConstResult ConstantResult(SyntaxNode body)
  {
    static ConstResult Lit(ExpressionSyntax? e)
    {
      while (e is ParenthesizedExpressionSyntax p) e = p.Expression;
      if (e is LiteralExpressionSyntax l && l.IsKind(SyntaxKind.TrueLiteralExpression)) return ConstResult.True;
      if (e is LiteralExpressionSyntax f && f.IsKind(SyntaxKind.FalseLiteralExpression)) return ConstResult.False;
      return ConstResult.Unknown;
    }
    if (body is ExpressionSyntax ex) return Lit(ex);
    if (body is not BlockSyntax b) return ConstResult.Unknown;
    // Exactly one statement, `return true|false;`. Any other statement (an invocation, a declaration with an
    // initializer, ...) may throw or alter the decision, and cannot be proven safe syntactically.
    if (b.Statements.Count != 1 || b.Statements[0] is not ReturnStatementSyntax last) return ConstResult.Unknown;
    return Lit(last.Expression);
  }

  /* ------------------------------------------------------------------ Stage 9d Step 7: Static C# crash & file-parsing rules */

  private static string DescribeExceptionHandling(BlockSyntax? body, SyntaxNode? exprBody)
  {
    if (exprBody != null) return "expression-bodied with no try-catch block";
    if (body == null) return "no body";
    if (body.Statements.Count == 0) return "empty body";

    var tryStatements = body.DescendantNodes().OfType<TryStatementSyntax>().ToList();
    if (tryStatements.Count == 0) return "no try-catch block present";

    if (body.Statements.Count == 1 && body.Statements[0] is TryStatementSyntax topTry)
    {
      if (topTry.Catches.Count == 0) return "enclosing top-level try-finally block without catch clause";
      bool catchesAll = topTry.Catches.Any(c => c.Declaration == null || c.Declaration.Type.ToString() is "Exception" or "System.Exception");
      return catchesAll
        ? "enclosing top-level try-catch block catching all exceptions"
        : "enclosing top-level try-catch block catching specific exception(s) only";
    }

    return "partial/nested try-catch block(s) present; statements outside try-catch remain unhandled";
  }

  private static string EnclosingRequestAssociation(SyntaxNode node)
  {
    var cls = node.Ancestors().OfType<ClassDeclarationSyntax>().FirstOrDefault();
    if (cls != null)
    {
      var isController = (cls.BaseList?.Types.Any(t => t.Type.ToString().Contains("Controller")) ?? false)
        || Attrs(cls.AttributeLists).Any(a => AttrName(a) is "ApiController" or "Route");
      if (isController)
      {
        var method = node.Ancestors().OfType<MethodDeclarationSyntax>().FirstOrDefault();
        var mName = method?.Identifier.Text ?? "unknown";
        return $"request-path associated: controller '{cls.Identifier.Text}', action '{mName}' (syntactic)";
      }
    }
    var inv = node.Ancestors().OfType<InvocationExpressionSyntax>().FirstOrDefault(i => CalleeName(i) is "MapGet" or "MapPost" or "MapPut" or "MapDelete" or "MapMethods" or "Map");
    if (inv != null)
    {
      return $"request-path associated: minimal API handler for '{CalleeName(inv)}' (syntactic)";
    }
    return "unassociated with request-handling path (syntactic)";
  }

  private static bool HasSyntacticSizeBound(SyntaxNode node)
  {
    var block = node.Ancestors().OfType<BlockSyntax>().FirstOrDefault();
    if (block == null) return false;
    var blockText = block.ToString();
    return blockText.Contains(".Length") || blockText.Contains(".Capacity") || blockText.Contains("Limit") || blockText.Contains("MaxLength");
  }

  private void CrashAndFileRules(string path, SyntaxNode root)
  {
    foreach (var n in root.DescendantNodes())
    {
      var (l, c) = Pos(n);
      switch (n)
      {
        // 1. CRASH-001: async void method & CRASH-004: Recursive method calls
        case MethodDeclarationSyntax m:
        {
          var mName = m.Identifier.Text;
          if (m.ReturnType is PredefinedTypeSyntax pt && pt.Keyword.IsKind(SyntaxKind.VoidKeyword) && m.Modifiers.Any(SyntaxKind.AsyncKeyword))
          {
            var ehContext = DescribeExceptionHandling(m.Body, m.ExpressionBody);
            _rules.Add(new RuleFact("CDAS-CS-CRASH-ASYNC-VOID", "STATICALLY_CONFIRMED", path, l, c, mName,
              $"async void method '{mName}': pattern exhibits unhandled-exception process termination hazard; exception-handling context: {ehContext}; static pattern only, runtime crash is not proven (CRASH-001)",
              Short(m)));
          }

          // CRASH-004: Recursive method calls
          var recursiveCalls = (m.Body?.DescendantNodes() ?? m.ExpressionBody?.DescendantNodes() ?? Enumerable.Empty<SyntaxNode>())
            .OfType<InvocationExpressionSyntax>()
            .Where(call => CalleeName(call) == mName && SelfReceiver(call, m) != SelfCall.No && ArgsFit(m, call.ArgumentList.Arguments.Count))
            .ToList();
          // Another method with the same name in this type that also accepts this many arguments may be the one called.
          var siblingFits = (m.Parent as TypeDeclarationSyntax)?.Members.OfType<MethodDeclarationSyntax>()
            .Where(o => o != m && o.Identifier.Text == mName).ToList() ?? new List<MethodDeclarationSyntax>();
          foreach (var call in recursiveCalls)
          {
            var (rl, rc) = Pos(call);
            var receiver = SelfReceiver(call, m);
            var overload = siblingFits.Any(o => ArgsFit(o, call.ArgumentList.Arguments.Count));
            var hasGuard = call.Ancestors().Any(a => a is IfStatementSyntax or ConditionalExpressionSyntax)
              || (m.Body?.Statements.OfType<IfStatementSyntax>().Any() ?? false);
            var status = hasGuard || overload || receiver == SelfCall.Maybe ? "UNRESOLVED" : "STATICALLY_CONFIRMED";
            var guardDetail = hasGuard
              ? "conditional branch present; base case condition not evaluated syntactically; unbounded recursion is not claimed"
              : "unconditional direct recursive call; no enclosing syntactic base case condition; potential unbounded recursion hazard";
            if (overload) guardDetail += $"; another '{mName}' overload in this type also takes {call.ArgumentList.Arguments.Count} argument(s), so the call may select it (needs semantic resolution)";
            if (receiver == SelfCall.Maybe) guardDetail += "; the call is on another instance whose declared type is this type (recursion through that instance)";
            _rules.Add(new RuleFact("CDAS-CS-CRASH-RECURSION", status, path, rl, rc, mName,
              $"recursive method call in '{mName}': statically identifiable recursion; {guardDetail}; static finding only, runtime recursion limit depends on inputs (CRASH-004)", Short(call)));
          }
          break;
        }

        case LocalFunctionStatementSyntax lf when lf.ReturnType is PredefinedTypeSyntax pt && pt.Keyword.IsKind(SyntaxKind.VoidKeyword) && lf.Modifiers.Any(SyntaxKind.AsyncKeyword):
        {
          var ehContext = DescribeExceptionHandling(lf.Body, lf.ExpressionBody);
          _rules.Add(new RuleFact("CDAS-CS-CRASH-ASYNC-VOID", "STATICALLY_CONFIRMED", path, l, c, lf.Identifier.Text,
            $"async void local function '{lf.Identifier.Text}': pattern exhibits unhandled-exception process termination hazard; exception-handling context: {ehContext}; static pattern only, runtime crash is not proven (CRASH-001)",
            Short(lf)));
          break;
        }

        // 2. Invocations: Environment.Exit / FailFast (CRASH-002), ReadToEnd (CRASH-003/007), dangerous deserializers (CRASH-008), unbounded File read (D5), Regex timeout (CRASH-009)
        case InvocationExpressionSyntax inv:
        {
          var callee = CalleeName(inv);
          if (callee is null) break;

          // CRASH-002: Process termination
          if (callee is "Exit" or "FailFast")
          {
            var exprStr = inv.Expression is MemberAccessExpressionSyntax ma ? ma.Expression.ToString() : "";
            if (exprStr.EndsWith("Environment", StringComparison.Ordinal))
            {
              var reqAssoc = EnclosingRequestAssociation(inv);
              _rules.Add(new RuleFact("CDAS-CS-CRASH-PROCESS-TERMINATION", "STATICALLY_CONFIRMED", path, l, c, callee,
                $"explicit process termination call '{Short(inv)}': static finding of direct termination invocation; {reqAssoc}; execution depends on control flow reaching this point (CRASH-002)", Short(inv)));
            }
          }

          // CRASH-003 / 007: ReadToEnd without size bound
          if (callee is "ReadToEnd" or "ReadToEndAsync")
          {
            var bounded = HasSyntacticSizeBound(inv);
            if (!bounded)
            {
              _rules.Add(new RuleFact("CDAS-CS-CRASH-UNBOUNDED-STREAM-READ", "UNRESOLVED", path, l, c, callee,
                $"stream read '{Short(inv)}': potentially unbounded stream read without identifiable syntactic size bounds; susceptibility to memory exhaustion depends on stream size at runtime (CRASH-003/007)", Short(inv)));
            }
          }

          // CRASH-008: Insecure deserializers
          if (callee is "Deserialize")
          {
            var exprStr = inv.Expression is MemberAccessExpressionSyntax ma ? ma.Expression.ToString() : "";
            var isBinaryFormatter = exprStr.EndsWith("BinaryFormatter", StringComparison.Ordinal)
              || exprStr.Contains("BinaryFormatter")
              || exprStr == "bf"
              || exprStr.EndsWith("Formatter", StringComparison.Ordinal)
              || (inv.Ancestors().OfType<BlockSyntax>().FirstOrDefault()?.DescendantNodes().OfType<VariableDeclarationSyntax>().Any(v => v.Type.ToString().Contains("BinaryFormatter")) ?? false);
            if (isBinaryFormatter)
            {
              _rules.Add(new RuleFact("CDAS-CS-CRASH-DESERIALIZER", "STATICALLY_CONFIRMED", path, l, c, callee,
                $"BinaryFormatter.Deserialize call '{Short(inv)}': static pattern finding; vulnerability to parser crash or arbitrary execution depends on untrusted input reaching this site at runtime (CRASH-008)", Short(inv)));
            }
          }

          // D5: Unbounded file parsing / reading
          if (callee is "ReadAllText" or "ReadAllBytes" or "ReadAllLines")
          {
            var exprStr = inv.Expression is MemberAccessExpressionSyntax ma ? ma.Expression.ToString() : "";
            if (exprStr.EndsWith("File", StringComparison.Ordinal) || exprStr == "System.IO.File")
            {
              _rules.Add(new RuleFact("CDAS-CS-FILE-UNBOUNDED-READ", "UNRESOLVED", path, l, c, callee,
                $"unbounded file read '{Short(inv)}': static pattern reads entire file into memory without apparent size bounds; susceptibility to memory exhaustion depends on file size at runtime (D5)", Short(inv)));
            }
          }

          // CRASH-009: Regex without matchTimeout
          if (callee is "Match" or "Matches" or "IsMatch" or "Replace" or "Split")
          {
            var exprStr = inv.Expression is MemberAccessExpressionSyntax ma ? ma.Expression.ToString() : "";
            if (exprStr.EndsWith("Regex", StringComparison.Ordinal) || exprStr == "System.Text.RegularExpressions.Regex")
            {
              if (!_hasGlobalRegexTimeout)
              {
                var args = inv.ArgumentList.Arguments;
                bool hasTimeout = args.Any(a => a.Expression.ToString().Contains("TimeSpan") || a.Expression.ToString().Contains("FromSeconds") || a.Expression.ToString().Contains("FromMilliseconds"));
                if (!hasTimeout && args.Count >= 2)
                {
                  _rules.Add(new RuleFact("CDAS-CS-CRASH-REGEX-TIMEOUT", "UNRESOLVED", path, l, c, callee,
                    $"Regex.{callee} call '{Short(inv)}' without syntactic matchTimeout: potentially unbounded regex execution; timeout is not established locally or globally in analyzed sources (CRASH-009)", Short(inv)));
                }
              }
            }
          }
          break;
        }

        // 3. Object Creation: new Regex(...) without timeout parameter
        case ObjectCreationExpressionSyntax oce:
        {
          var typeName = SimpleTypeName(oce.Type);
          if (typeName == "Regex")
          {
            if (!_hasGlobalRegexTimeout)
            {
              var args = oce.ArgumentList?.Arguments ?? default;
              bool hasTimeout = args.Any(a => a.Expression.ToString().Contains("TimeSpan") || a.Expression.ToString().Contains("FromSeconds") || a.Expression.ToString().Contains("FromMilliseconds"));
              if (!hasTimeout && args.Count >= 1)
              {
                _rules.Add(new RuleFact("CDAS-CS-CRASH-REGEX-TIMEOUT", "UNRESOLVED", path, l, c, "Regex",
                  $"new Regex(...) constructor without syntactic matchTimeout: potentially unbounded regex execution; timeout is not established locally or globally in analyzed sources (CRASH-009)", Short(oce)));
              }
            }
          }
          else if (typeName == "BinaryFormatter")
          {
            _rules.Add(new RuleFact("CDAS-CS-CRASH-DESERIALIZER", "STATICALLY_CONFIRMED", path, l, c, "BinaryFormatter",
              $"instantiation of BinaryFormatter: static pattern finding; unsafe deserializer (CRASH-008)", Short(oce)));
          }
          break;
        }

        // 4. Property assignment & Event subscription
        case AssignmentExpressionSyntax assign:
        {
          if (assign.IsKind(SyntaxKind.AddAssignmentExpression))
          {
            string? ehContext = null;
            string? handlerKind = null;
            if (assign.Right is ParenthesizedLambdaExpressionSyntax pl && pl.Modifiers.Any(SyntaxKind.AsyncKeyword))
            {
              handlerKind = "async lambda event handler";
              ehContext = DescribeExceptionHandling(pl.Body as BlockSyntax, pl.ExpressionBody);
            }
            else if (assign.Right is SimpleLambdaExpressionSyntax sl && sl.Modifiers.Any(SyntaxKind.AsyncKeyword))
            {
              handlerKind = "async lambda event handler";
              ehContext = DescribeExceptionHandling(sl.Body as BlockSyntax, sl.ExpressionBody);
            }
            else if (assign.Right is AnonymousMethodExpressionSyntax am && am.Modifiers.Any(SyntaxKind.AsyncKeyword))
            {
              handlerKind = "async anonymous method event handler";
              ehContext = DescribeExceptionHandling(am.Block, null);
            }

            if (handlerKind != null && ehContext != null)
            {
              var target = Short(assign.Left);
              _rules.Add(new RuleFact("CDAS-CS-CRASH-ASYNC-VOID", "STATICALLY_CONFIRMED", path, l, c, target,
                $"{handlerKind} subscribed to '{target}': pattern exhibits unhandled-exception process termination hazard; exception-handling context: {ehContext}; static pattern only, runtime crash is not proven (CRASH-001)",
                Short(assign)));
            }
          }
          else if (assign.IsKind(SyntaxKind.SimpleAssignmentExpression))
          {
            var left = assign.Left.ToString();
            var right = assign.Right.ToString();
            if (left.EndsWith("TypeNameHandling", StringComparison.Ordinal) && (right.Contains("All") || right.Contains("Auto") || right.Contains("Objects") || right.Contains("Arrays")))
            {
              _rules.Add(new RuleFact("CDAS-CS-CRASH-DESERIALIZER", "STATICALLY_CONFIRMED", path, l, c, "TypeNameHandling",
                $"TypeNameHandling set to {right}: static pattern finding; allows arbitrary type instantiation leading to deserializer crashes/RCE (CRASH-008)", Short(assign)));
            }
            else if (left.EndsWith("DtdProcessing", StringComparison.Ordinal) && right.Contains("Parse"))
            {
              _rules.Add(new RuleFact("CDAS-CS-CRASH-DESERIALIZER", "STATICALLY_CONFIRMED", path, l, c, "DtdProcessing",
                $"DtdProcessing set to Parse: static pattern finding; XML external entity / DTD parsing enabled, vulnerable to XML bomb / parser crashes (CRASH-008)", Short(assign)));
            }
          }
          break;
        }
      }
    }
  }
}

