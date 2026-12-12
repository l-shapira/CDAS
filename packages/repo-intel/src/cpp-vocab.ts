import { hashJson } from "@cdas/core";
import { FRAMEWORKS } from "./catalog.js";

/**
 * Stage 5B CDAS-owned, versioned and hashed C++ vocabularies: route-registration patterns (keyed by Stage 4a catalog
 * framework ids), risky-API table, class-base patterns and the required coverage categories. Tree-sitter provides the
 * syntax; everything here is what CDAS decides that syntax means. A name match is NAME_BASED_STATIC evidence: it never
 * proves the call resolves to the framework/library function (no preprocessor, no overload resolution, no headers).
 */

export const CPP_RULES_VERSION = 1;

export type RouteKind = "http" | "websocket" | "rpc" | "transport";

export interface RoutePattern {
  id: string;
  /** Stage 4a catalog framework id (validated by test against `FRAMEWORKS`). */
  framework: string;
  kind: RouteKind;
  mechanism: "macro" | "method" | "function";
  /** Callee names (last identifier of the call target). */
  callee: string[];
  /** Required qualifier (last scope segment of `Scope::name(...)`), when the shape needs one. */
  scope?: string;
  /** Receiver must be an object expression (`obj.name(...)` / `obj->name(...)`). */
  receiver?: boolean;
  /** `curried`: `NAME(args)(handler)`, possibly with `.methods(...)` style calls in between. */
  shape: "call" | "curried";
  path_arg: number | null;
  handler_arg: number | null;
  method: { fixed?: string; arg?: number; from_callee?: "upper" | "suffix"; chain?: string };
  /** Include-path substrings (case-insensitive) that corroborate the framework in the same file. */
  includes: string[];
}

const P = (p: RoutePattern): RoutePattern => p;
const VERBS = ["Get", "Post", "Put", "Delete", "Patch", "Options", "Head"];

export const ROUTE_PATTERNS: readonly RoutePattern[] = [
  P({ id: "crow.route", framework: "crow", kind: "http", mechanism: "macro", callee: ["CROW_ROUTE", "CROW_BP_ROUTE"], shape: "curried", path_arg: 1, handler_arg: 0, method: { chain: "methods" }, includes: ["crow.h", "crow/", "crow_all.h"] }),
  P({ id: "crow.websocket", framework: "crow", kind: "websocket", mechanism: "macro", callee: ["CROW_WEBSOCKET_ROUTE"], shape: "call", path_arg: 1, handler_arg: null, method: { fixed: "GET" }, includes: ["crow.h", "crow/", "crow_all.h"] }),
  P({ id: "httplib.verb", framework: "cpp-httplib", kind: "http", mechanism: "method", callee: VERBS, receiver: true, shape: "call", path_arg: 0, handler_arg: 1, method: { from_callee: "upper" }, includes: ["httplib.h"] }),
  P({ id: "drogon.registerHandler", framework: "drogon", kind: "http", mechanism: "method", callee: ["registerHandler"], receiver: true, shape: "call", path_arg: 0, handler_arg: 1, method: {}, includes: ["drogon/"] }),
  P({ id: "drogon.method-add", framework: "drogon", kind: "http", mechanism: "macro", callee: ["ADD_METHOD_TO", "ADD_METHOD_VIA_REGEX", "METHOD_ADD"], shape: "call", path_arg: 1, handler_arg: 0, method: {}, includes: ["drogon/"] }),
  P({ id: "drogon.ws-path-add", framework: "drogon", kind: "websocket", mechanism: "macro", callee: ["WS_PATH_ADD"], shape: "call", path_arg: 0, handler_arg: null, method: { fixed: "GET" }, includes: ["drogon/"] }),
  P({ id: "pistache.routes", framework: "pistache", kind: "http", mechanism: "function", callee: VERBS, scope: "Routes", shape: "call", path_arg: 1, handler_arg: 2, method: { from_callee: "upper" }, includes: ["pistache/"] }),
  P({ id: "oatpp.endpoint", framework: "oatpp", kind: "http", mechanism: "macro", callee: ["ENDPOINT", "ENDPOINT_ASYNC"], shape: "call", path_arg: 1, handler_arg: 2, method: { arg: 0 }, includes: ["oatpp/"] }),
  P({ id: "restinio.http-verb", framework: "restinio", kind: "http", mechanism: "method", callee: ["http_get", "http_post", "http_put", "http_delete", "http_patch", "http_head", "http_options"], receiver: true, shape: "call", path_arg: 0, handler_arg: 1, method: { from_callee: "suffix" }, includes: ["restinio/"] }),
  P({ id: "uwebsockets.verb", framework: "uwebsockets", kind: "http", mechanism: "method", callee: ["get", "post", "put", "del", "patch", "options", "head", "any"], receiver: true, shape: "call", path_arg: 0, handler_arg: 1, method: { from_callee: "upper" }, includes: ["uwebsockets/", "app.h"] }),
  P({ id: "uwebsockets.ws", framework: "uwebsockets", kind: "websocket", mechanism: "method", callee: ["ws"], receiver: true, shape: "call", path_arg: 0, handler_arg: 1, method: { fixed: "GET" }, includes: ["uwebsockets/", "app.h"] }),
  P({ id: "cpprestsdk.support", framework: "cpprestsdk", kind: "http", mechanism: "method", callee: ["support"], receiver: true, shape: "call", path_arg: null, handler_arg: 1, method: { arg: 0 }, includes: ["cpprest/"] }),
  P({ id: "libevent.set-cb", framework: "libevent-http", kind: "http", mechanism: "function", callee: ["evhttp_set_cb"], shape: "call", path_arg: 1, handler_arg: 2, method: {}, includes: ["event2/http.h", "evhttp.h"] }),
  P({ id: "libevent.gencb", framework: "libevent-http", kind: "http", mechanism: "function", callee: ["evhttp_set_gencb"], shape: "call", path_arg: null, handler_arg: 1, method: {}, includes: ["event2/http.h", "evhttp.h"] }),
  P({ id: "civetweb.request-handler", framework: "civetweb", kind: "http", mechanism: "function", callee: ["mg_set_request_handler"], shape: "call", path_arg: 1, handler_arg: 2, method: {}, includes: ["civetweb.h"] }),
  P({ id: "mongoose.http-listen", framework: "mongoose", kind: "http", mechanism: "function", callee: ["mg_http_listen"], shape: "call", path_arg: 1, handler_arg: 2, method: {}, includes: ["mongoose.h"] }),
  P({ id: "libmicrohttpd.start-daemon", framework: "libmicrohttpd", kind: "http", mechanism: "function", callee: ["MHD_start_daemon"], shape: "call", path_arg: null, handler_arg: 4, method: {}, includes: ["microhttpd.h"] }),
  P({ id: "websocketpp.handlers", framework: "websocketpp", kind: "websocket", mechanism: "method", callee: ["set_message_handler", "set_open_handler", "set_http_handler"], receiver: true, shape: "call", path_arg: null, handler_arg: 0, method: {}, includes: ["websocketpp/"] }),
  P({ id: "grpc.register-service", framework: "grpc", kind: "rpc", mechanism: "method", callee: ["RegisterService"], receiver: true, shape: "call", path_arg: null, handler_arg: 0, method: {}, includes: ["grpcpp/", "grpc++/"] }),
  P({ id: "asio.accept", framework: "asio", kind: "transport", mechanism: "method", callee: ["async_accept", "accept"], receiver: true, shape: "call", path_arg: null, handler_arg: null, method: {}, includes: ["asio", "boost/asio"] }),
];

/** Class-base patterns: a class deriving from one of these is a handler/service candidate (members are the entry points). */
export interface ClassPattern { id: string; framework: string; kind: RouteKind; bases: string[]; entry_methods: string[]; includes: string[] }
export const CLASS_PATTERNS: readonly ClassPattern[] = [
  { id: "poco.request-handler", framework: "poco-net", kind: "http", bases: ["HTTPRequestHandler", "HTTPRequestHandlerFactory"], entry_methods: ["handleRequest", "createRequestHandler"], includes: ["poco/net/"] },
  { id: "drogon.controller", framework: "drogon", kind: "http", bases: ["HttpController", "HttpSimpleController", "WebSocketController"], entry_methods: [], includes: ["drogon/"] },
  { id: "grpc.service", framework: "grpc", kind: "rpc", bases: ["Service", "AsyncService", "CallbackService", "WithAsyncMethod_"], entry_methods: [], includes: ["grpcpp/", "grpc++/", ".grpc.pb.h"] },
  { id: "pistache.handler", framework: "pistache", kind: "http", bases: ["Handler"], entry_methods: ["onRequest"], includes: ["pistache/"] },
  { id: "restbed.service", framework: "restbed", kind: "http", bases: [], entry_methods: [], includes: ["restbed"] },
];

/** Route-like registrars not in the catalog: reported as custom candidates, never as endpoints. */
export const CUSTOM_REGISTRAR_NAMES = ["get", "post", "put", "delete", "del", "patch", "route", "add_route", "addroute", "register_route", "registerroute", "handle", "on", "use", "mount", "bind", "register_handler", "registerhandler", "add_handler", "addhandler"];

/* ---------- risky APIs: observations, never automatic FAIL ---------- */

export type CppCategoryId =
  | "memory-safety" | "undefined-behavior" | "bounds-integer" | "object-lifetimes" | "resource-safety" | "concurrency"
  | "parsers-deserialization" | "network-api" | "native-interfaces" | "build-flags";

export interface ApiSpec {
  kind: string;
  category: CppCategoryId;
  /** What the call shape lets a reader check (indexes into the argument list). */
  dest?: number; src?: number; size?: number; format?: number;
  note: string;
}

const A = (kind: string, category: CppCategoryId, note: string, o: Partial<ApiSpec> = {}): ApiSpec => ({ kind, category, note, ...o });

export const RISKY_APIS: Readonly<Record<string, ApiSpec>> = {
  strcpy: A("UNBOUNDED_COPY", "memory-safety", "copies until NUL with no destination bound", { dest: 0, src: 1 }),
  stpcpy: A("UNBOUNDED_COPY", "memory-safety", "copies until NUL with no destination bound", { dest: 0, src: 1 }),
  wcscpy: A("UNBOUNDED_COPY", "memory-safety", "wide copy until NUL with no destination bound", { dest: 0, src: 1 }),
  strcat: A("UNBOUNDED_COPY", "memory-safety", "appends until NUL with no destination bound", { dest: 0, src: 1 }),
  wcscat: A("UNBOUNDED_COPY", "memory-safety", "wide append until NUL with no destination bound", { dest: 0, src: 1 }),
  sprintf: A("UNBOUNDED_FORMAT_WRITE", "memory-safety", "formats into a buffer with no size", { dest: 0, format: 1 }),
  vsprintf: A("UNBOUNDED_FORMAT_WRITE", "memory-safety", "formats into a buffer with no size", { dest: 0, format: 1 }),
  gets: A("UNBOUNDED_READ", "memory-safety", "reads a line with no size limit", { dest: 0 }),
  scanf: A("FORMATTED_READ", "memory-safety", "formatted read: an unbounded %s conversion writes without a limit", { format: 0 }),
  sscanf: A("FORMATTED_READ", "memory-safety", "formatted read: an unbounded %s conversion writes without a limit", { format: 1 }),
  fscanf: A("FORMATTED_READ", "memory-safety", "formatted read: an unbounded %s conversion writes without a limit", { format: 1 }),
  strncpy: A("SIZE_CONTROLLED_COPY", "bounds-integer", "bounded copy; does not guarantee NUL termination and the size argument decides safety", { dest: 0, src: 1, size: 2 }),
  strncat: A("SIZE_CONTROLLED_COPY", "bounds-integer", "bounded append; the size is the remaining space, not the buffer size", { dest: 0, src: 1, size: 2 }),
  memcpy: A("SIZE_CONTROLLED_COPY", "bounds-integer", "copy whose safety depends on the size argument and both capacities", { dest: 0, src: 1, size: 2 }),
  memmove: A("SIZE_CONTROLLED_COPY", "bounds-integer", "copy whose safety depends on the size argument and both capacities", { dest: 0, src: 1, size: 2 }),
  memset: A("SIZE_CONTROLLED_WRITE", "bounds-integer", "fill whose safety depends on the size argument and the capacity", { dest: 0, size: 2 }),
  snprintf: A("FORMAT_CALL", "bounds-integer", "bounded formatting; the size argument and the format decide safety", { dest: 0, size: 1, format: 2 }),
  printf: A("FORMAT_CALL", "memory-safety", "format string call", { format: 0 }),
  fprintf: A("FORMAT_CALL", "memory-safety", "format string call", { format: 1 }),
  syslog: A("FORMAT_CALL", "memory-safety", "format string call", { format: 1 }),
  alloca: A("STACK_ALLOCATION", "memory-safety", "stack allocation sized at run time", { size: 0 }),
  _alloca: A("STACK_ALLOCATION", "memory-safety", "stack allocation sized at run time", { size: 0 }),
  malloc: A("ALLOCATION", "bounds-integer", "allocation whose size expression decides overflow exposure", { size: 0 }),
  calloc: A("ALLOCATION", "bounds-integer", "allocation (count, size)", { size: 0 }),
  realloc: A("ALLOCATION", "bounds-integer", "reallocation whose size expression decides overflow exposure", { size: 1 }),
  free: A("DEALLOCATION", "memory-safety", "release: pairing, double release and use after release need flow analysis", { dest: 0 }),
  atoi: A("UNCHECKED_CONVERSION", "bounds-integer", "string-to-int conversion without error reporting", { src: 0 }),
  atol: A("UNCHECKED_CONVERSION", "bounds-integer", "string-to-long conversion without error reporting", { src: 0 }),
  atoll: A("UNCHECKED_CONVERSION", "bounds-integer", "string-to-long-long conversion without error reporting", { src: 0 }),
  atof: A("UNCHECKED_CONVERSION", "bounds-integer", "string-to-double conversion without error reporting", { src: 0 }),
  system: A("COMMAND_EXECUTION", "native-interfaces", "executes a shell command", { src: 0 }),
  popen: A("COMMAND_EXECUTION", "native-interfaces", "executes a shell command", { src: 0 }),
  _wsystem: A("COMMAND_EXECUTION", "native-interfaces", "executes a shell command", { src: 0 }),
  WinExec: A("COMMAND_EXECUTION", "native-interfaces", "executes a command line", { src: 0 }),
  execl: A("COMMAND_EXECUTION", "native-interfaces", "executes a program", { src: 0 }),
  execlp: A("COMMAND_EXECUTION", "native-interfaces", "executes a program", { src: 0 }),
  execv: A("COMMAND_EXECUTION", "native-interfaces", "executes a program", { src: 0 }),
  execvp: A("COMMAND_EXECUTION", "native-interfaces", "executes a program", { src: 0 }),
  execve: A("COMMAND_EXECUTION", "native-interfaces", "executes a program", { src: 0 }),
  CreateProcessA: A("COMMAND_EXECUTION", "native-interfaces", "executes a program", { src: 0 }),
  CreateProcessW: A("COMMAND_EXECUTION", "native-interfaces", "executes a program", { src: 0 }),
  ShellExecuteA: A("COMMAND_EXECUTION", "native-interfaces", "executes a program", { src: 2 }),
  ShellExecuteW: A("COMMAND_EXECUTION", "native-interfaces", "executes a program", { src: 2 }),
  fopen: A("RESOURCE_ACQUIRE", "resource-safety", "acquires a file handle (release: fclose)", {}),
  socket: A("RESOURCE_ACQUIRE", "resource-safety", "acquires a socket (release: close/closesocket)", {}),
  accept: A("RESOURCE_ACQUIRE", "resource-safety", "acquires a connection socket (release: close/closesocket)", {}),
  CreateFileA: A("RESOURCE_ACQUIRE", "resource-safety", "acquires a handle (release: CloseHandle)", {}),
  CreateFileW: A("RESOURCE_ACQUIRE", "resource-safety", "acquires a handle (release: CloseHandle)", {}),
  pthread_create: A("THREAD_CREATE", "concurrency", "starts a thread; shared-state access needs analysis", {}),
  pthread_mutex_lock: A("MANUAL_LOCK", "concurrency", "manual lock: every exit path must unlock", {}),
  pthread_mutex_unlock: A("MANUAL_UNLOCK", "concurrency", "manual unlock", {}),
};

/** Release function names for acquire APIs (same enclosing function check only). */
export const RELEASE_APIS: Readonly<Record<string, string[]>> = {
  fopen: ["fclose"], socket: ["close", "closesocket", "shutdown"], accept: ["close", "closesocket", "shutdown"],
  CreateFileA: ["CloseHandle"], CreateFileW: ["CloseHandle"],
};

/** Member-call names recorded as name-based concurrency observations (receiver type unknown). */
export const METHOD_OBSERVATIONS: Readonly<Record<string, ApiSpec>> = {
  detach: A("THREAD_DETACH", "concurrency", "member call named detach(): a detached thread's lifetime and its captures are not tracked (receiver type not resolved)", {}),
  lock: A("MANUAL_LOCK", "concurrency", "member call named lock(): every exit path must unlock (receiver type not resolved)", {}),
  unlock: A("MANUAL_UNLOCK", "concurrency", "member call named unlock() (receiver type not resolved)", {}),
};

export const CAST_KINDS = ["reinterpret_cast", "const_cast"] as const;

/* ---------- required coverage categories (buildplan Stage 5B) ---------- */

export interface CategorySpec {
  id: CppCategoryId;
  title: string;
  /** Syntactic checks CDAS performs for this category. */
  performed: string[];
  /** What the category needs that syntax cannot provide. */
  not_performed: string[];
  deferred_to: string;
}
const SEMANTIC = "Stage 8 sandbox (Clang AST / CodeQL need compilation context); dynamic evidence Stage 10";

export const CATEGORIES: readonly CategorySpec[] = [
  { id: "memory-safety", title: "Memory safety (OOB, overflow, use-after-free, double/invalid free, dangling, uninitialized)",
    performed: ["unbounded copy/format/read API call sites", "raw new/delete", "alloca", "free call sites", "literal-size overflow for strcpy into a local char array", "gets"],
    not_performed: ["use-after-free", "double/invalid free", "dangling pointers/references", "uninitialized memory", "buffer capacity of non-local destinations"], deferred_to: SEMANTIC },
  { id: "undefined-behavior", title: "Undefined behavior (signed overflow, invalid shifts, alignment, invalid casts, null dereference)",
    performed: ["reinterpret_cast / const_cast sites"],
    not_performed: ["signed overflow", "invalid shifts", "alignment", "null dereference", "cast validity (needs types)"], deferred_to: SEMANTIC },
  { id: "bounds-integer", title: "Bounds and integer arithmetic (allocation-size math, truncation, sign conversion, length/count mismatch, pointer arithmetic)",
    performed: ["arithmetic in allocation size expressions", "non-literal size arguments of copy/fill calls", "unchecked string-to-number conversions"],
    not_performed: ["truncation and signed/unsigned conversion (needs types)", "length/count mismatch", "pointer arithmetic bounds", "overflow range analysis"], deferred_to: SEMANTIC },
  { id: "object-lifetimes", title: "Object lifetimes",
    performed: [], not_performed: ["lifetime/ownership analysis (needs types, templates and overload resolution)"], deferred_to: SEMANTIC },
  { id: "resource-safety", title: "Resource safety (descriptors, sockets, handles, locks, ownership, cleanup, exception paths)",
    performed: ["acquire/release API names within one function body"],
    not_performed: ["ownership transfer", "cleanup on exception and early-return paths", "RAII wrapper recognition (needs types)"], deferred_to: SEMANTIC },
  { id: "concurrency", title: "Concurrency (races, deadlocks, shared state, atomicity, TOCTOU)",
    performed: ["thread creation / detach sites", "manual lock/unlock call names"],
    not_performed: ["data races", "deadlocks", "shared-state identification", "atomicity", "TOCTOU"], deferred_to: "Stage 10 (sanitizers/fuzzing, sandboxed) and Stage 8 semantic analysis" },
  { id: "parsers-deserialization", title: "Parsers and deserialization (malformed binary input, length fields, nesting, compression limits, truncation, oversized input)",
    performed: [], not_performed: ["no syntactic extractor: needs dataflow from network/file input to length-controlled copies across functions"], deferred_to: "Stage 8 semantic analysis; Stage 10 fuzzing" },
  { id: "network-api", title: "Network/API security (request parsing, authentication, authority integrity, authorization, webhook signatures, replay, endpoint inventory, resource exhaustion)",
    performed: ["route/handler registration patterns from the C++ framework catalog", "listener/transport sites", "request-derived arguments of risky calls within one handler body"],
    not_performed: ["custom and macro-expanded registrations", "authentication/authorization recognition", "webhook signature ordering", "replay protection", "resource-exhaustion limits"], deferred_to: SEMANTIC },
  { id: "native-interfaces", title: "Native interfaces (P/Invoke, C ABI, FFI, shared libraries, C#/Node boundaries)",
    performed: ["extern \"C\" linkage", "export attributes (dllexport / visibility default)", "JNI and N-API/NAN/pybind11 entry points", "command-execution API call sites"],
    not_performed: ["ABI layout/ownership across the boundary", "matching managed/Node declarations to native exports"], deferred_to: SEMANTIC },
  { id: "build-flags", title: "Build flags as observations (feeds Stage 11)",
    performed: ["flags_of_interest recorded by the Stage 4a build-metadata reader"],
    not_performed: ["flags from build scripts that were not evaluated", "effective flags per translation unit without compile_commands.json"], deferred_to: "Stage 11 (native dependency and supply-chain analysis)" },
];

/** Later-stage obligations Stage 5B defines but never performs. */
export const LATER_STAGE_OBLIGATIONS = [
  { id: "cpp.clang-ast", stage: "Stage 8", detail: "Clang AST (`clang -ast-dump=json`, clang-tidy, Static Analyzer) needs compilation context: sandbox-controlled execution" },
  { id: "cpp.codeql", stage: "Stage 8", detail: "CodeQL C/C++ database creation requires build tracing: sandbox-controlled execution" },
  { id: "cpp.sanitizers-fuzzing", stage: "Stage 10", detail: "ASan/UBSan/TSan builds and fuzz harnesses (sandboxed)" },
  { id: "cpp.native-dependencies", stage: "Stage 11", detail: "native dependency and supply-chain analysis (vcpkg/conan/CMake FetchContent)" },
] as const;

export const cppRulesHash = (): string => hashJson({
  version: CPP_RULES_VERSION, routes: ROUTE_PATTERNS, classes: CLASS_PATTERNS, custom: CUSTOM_REGISTRAR_NAMES,
  apis: RISKY_APIS, release: RELEASE_APIS, methods: METHOD_OBSERVATIONS, casts: CAST_KINDS, categories: CATEGORIES, later: LATER_STAGE_OBLIGATIONS,
});

export const catalogIds = (): Set<string> => new Set(FRAMEWORKS.filter((f) => f.language === "cpp").map((f) => f.id));
