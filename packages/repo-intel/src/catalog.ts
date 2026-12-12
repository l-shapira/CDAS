import { hashJson } from "@cdas/core";

/**
 * Versioned framework catalog (Stage 4a). Each entry says how CDAS recognizes a framework and what CDAS can
 * do with it today:
 * - SUPPORTED: a static adapter inventories its registrations: Node/JS/TS (Stage 4a) and C# ASP.NET Core, SignalR and
 *   gRPC (Stage 5, syntax-only Roslyn: receiver types are not bound, see the csharp.* analyses for what stays open).
 * - UNSUPPORTED: recognized, but no adapter: every file using it yields an explicit INCONCLUSIVE entry.
 * - DEFERRED: recognized from metadata only; semantic analysis belongs to a later stage (C++ → Stage 5B Clang
 *   AST/CodeQL). Inventory status NOT_PERFORMED, never "no endpoints".
 */

export const CATALOG_VERSION = 2;
export type AdapterStatus = "SUPPORTED" | "UNSUPPORTED" | "DEFERRED";
export type Surface = "http" | "websocket" | "graphql" | "rpc" | "message" | "transport";

export interface FrameworkEntry {
  id: string;
  language: "node" | "csharp" | "cpp" | "python";
  surfaces: Surface[];
  adapter: AdapterStatus;
  /** Package names (npm / NuGet / vcpkg / conan / CMake find_package / link targets), compared case-insensitively. */
  packages: string[];
  deferred_to: string | null;
}

const node = (id: string, surfaces: Surface[], adapter: AdapterStatus, packages: string[]): FrameworkEntry =>
  ({ id, language: "node", surfaces, adapter, packages, deferred_to: null });
const cs = (id: string, surfaces: Surface[], adapter: AdapterStatus, packages: string[]): FrameworkEntry =>
  ({ id, language: "csharp", surfaces, adapter, packages, deferred_to: null });
const cpp = (id: string, surfaces: Surface[], packages: string[]): FrameworkEntry =>
  ({ id, language: "cpp", surfaces, adapter: "DEFERRED", packages, deferred_to: "Stage 5B (Clang AST / CodeQL; compilation-dependent steps wait for the Stage 8 sandbox)" });

export const FRAMEWORKS: readonly FrameworkEntry[] = [
  node("express", ["http"], "SUPPORTED", ["express", "router"]),
  node("fastify", ["http"], "SUPPORTED", ["fastify"]),
  node("nestjs", ["http", "websocket", "graphql", "message"], "SUPPORTED", ["@nestjs/core", "@nestjs/common"]),
  node("ws", ["websocket"], "SUPPORTED", ["ws"]),
  node("socket.io", ["websocket"], "SUPPORTED", ["socket.io"]),
  node("graphql-http-mounts", ["graphql"], "SUPPORTED", ["express-graphql", "graphql-http", "@apollo/server", "apollo-server-express", "apollo-server", "graphql-yoga"]),
  node("kafkajs", ["message"], "SUPPORTED", ["kafkajs"]),
  node("amqplib", ["message"], "SUPPORTED", ["amqplib"]),
  node("bullmq", ["message"], "SUPPORTED", ["bullmq"]),
  node("koa", ["http"], "UNSUPPORTED", ["koa", "@koa/router", "koa-router"]),
  node("hapi", ["http"], "UNSUPPORTED", ["@hapi/hapi", "hapi"]),
  node("restify", ["http"], "UNSUPPORTED", ["restify"]),
  node("next", ["http"], "UNSUPPORTED", ["next"]),
  node("hono", ["http"], "UNSUPPORTED", ["hono"]),
  node("trpc", ["rpc"], "UNSUPPORTED", ["@trpc/server"]),
  node("grpc-js", ["rpc"], "UNSUPPORTED", ["@grpc/grpc-js", "grpc"]),
  node("node-http", ["http"], "UNSUPPORTED", ["http", "https", "http2", "node:http", "node:https", "node:http2"]),
  node("aws-sqs", ["message"], "UNSUPPORTED", ["@aws-sdk/client-sqs"]),
  node("google-pubsub", ["message"], "UNSUPPORTED", ["@google-cloud/pubsub"]),
  cs("aspnetcore", ["http"], "SUPPORTED", ["Microsoft.NET.Sdk.Web", "Microsoft.AspNetCore.App", "Microsoft.AspNetCore.Mvc"]),
  cs("signalr", ["websocket"], "SUPPORTED", ["Microsoft.AspNetCore.SignalR", "Microsoft.AspNetCore.SignalR.Core"]),
  cs("grpc-aspnetcore", ["rpc"], "SUPPORTED", ["Grpc.AspNetCore", "Grpc.AspNetCore.Server"]),
  cs("hotchocolate", ["graphql"], "UNSUPPORTED", ["HotChocolate.AspNetCore"]),
  cs("masstransit", ["message"], "UNSUPPORTED", ["MassTransit"]),
  cpp("crow", ["http", "websocket"], ["crow", "crowcpp", "Crow"]),
  cpp("drogon", ["http", "websocket"], ["drogon", "Drogon"]),
  cpp("pistache", ["http"], ["pistache"]),
  cpp("cpp-httplib", ["http"], ["cpp-httplib", "httplib"]),
  cpp("boost-beast", ["http", "websocket"], ["boost-beast", "Boost::beast", "beast"]),
  cpp("cpprestsdk", ["http", "websocket"], ["cpprestsdk", "cpprest"]),
  cpp("oatpp", ["http", "websocket"], ["oatpp", "oatpp-websocket"]),
  cpp("restbed", ["http"], ["restbed"]),
  cpp("civetweb", ["http", "websocket"], ["civetweb"]),
  cpp("uwebsockets", ["http", "websocket"], ["uwebsockets", "uWebSockets", "usockets"]),
  cpp("websocketpp", ["websocket"], ["websocketpp"]),
  cpp("grpc", ["rpc"], ["grpc", "gRPC", "gRPC::grpc++", "grpc++"]),
  cpp("mongoose", ["http", "websocket"], ["mongoose"]),
  cpp("poco-net", ["http", "websocket"], ["poco", "Poco::Net", "Poco"]),
  cpp("libmicrohttpd", ["http"], ["libmicrohttpd"]),
  cpp("proxygen", ["http"], ["proxygen"]),
  cpp("restinio", ["http", "websocket"], ["restinio"]),
  cpp("libwebsockets", ["websocket", "http"], ["libwebsockets"]),
  cpp("qt-httpserver", ["http"], ["Qt6::HttpServer", "qthttpserver"]),
  cpp("libevent-http", ["http"], ["libevent", "Libevent"]),
  cpp("asio", ["transport"], ["asio", "Boost::asio", "boost-asio"]),
];

export const catalogHash = (): string => hashJson({ version: CATALOG_VERSION, frameworks: FRAMEWORKS });

export function frameworksForPackage(language: FrameworkEntry["language"], pkg: string): FrameworkEntry[] {
  const p = pkg.toLowerCase();
  return FRAMEWORKS.filter((f) => f.language === language && f.packages.some((x) => x.toLowerCase() === p));
}

/** Node module specifiers (import/require) → framework. Subpaths (`express/lib/x`) count as the package. */
export function nodeFrameworkForModule(spec: string): FrameworkEntry | null {
  const pkg = spec.startsWith("@") ? spec.split("/").slice(0, 2).join("/") : spec.split("/")[0]!;
  return frameworksForPackage("node", pkg)[0] ?? frameworksForPackage("node", spec)[0] ?? null;
}

/** Webhook classification vocabulary (versioned with the catalog). A match makes a CANDIDATE, never a proof. */
export const WEBHOOK_TERMS = ["webhook", "webhooks", "hook", "hooks", "callback", "callbacks", "ipn"];
export const SIGNATURE_HEADERS = [
  "stripe-signature", "x-hub-signature", "x-hub-signature-256", "x-signature", "svix-signature", "webhook-signature",
  "x-twilio-signature", "x-shopify-hmac-sha256", "x-slack-signature", "paypal-transmission-sig", "x-paystack-signature",
];
export const TIMESTAMP_HEADERS = ["x-slack-request-timestamp", "svix-timestamp", "webhook-timestamp", "x-timestamp", "paypal-transmission-time"];
