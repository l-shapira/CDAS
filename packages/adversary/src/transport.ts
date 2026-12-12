import type { AdversaryConfig } from "./config.js";
import { wireFor, type HeadersShow, type MutationNote, type PushInput, type SkippedMutation, type WireOverride } from "./mutate.js";
import { TLS_CASE_MODES } from "./tlsAssets.js";
import type { MutationFamily } from "./vocab.js";

/**
 * Stage 9c TRANSPORT generation (doc "MITM / transport and channel integrity"). Every case comes from the declaration
 * (.cdas/adversary.json transport) and the CDAS TLS test certificates (src/tlsAssets.ts). What cannot be tested inside the sandbox
 * (the proxy's TLS, the app's own certificate, mutual TLS, signed outbound requests) is a NOT_PERFORMED skip record, never a PASS.
 * Declared requests are not modified for other families: only these cases add X-Forwarded-Proto and the declared proxy headers.
 */

type Only = { request_ids?: readonly string[] | undefined; families?: readonly (MutationFamily | "BASELINE")[] | undefined } | undefined;
type Push = (c: PushInput) => void;

const XFP = "X-Forwarded-Proto";
const TLS_MODE_TEXT: Record<(typeof TLS_CASE_MODES)[number], string> = {
  wrong_host: "a certificate for another host name (cdas-wrong-host.invalid) from the trusted CDAS test CA",
  expired: "an expired certificate (2000-2001) from the trusted CDAS test CA",
  untrusted_ca: "a certificate from a CA the target does not trust",
  self_signed: "a self-signed certificate",
};

export function generateTransport(cfg: AdversaryConfig, only: Only, push: Push, skipped: SkippedMutation[]): void {
  const skip = (request_id: string, reason: string): void => { skipped.push({ request_id, pointer: null, family: "TRANSPORT", reason }); };
  const t = cfg.transport;
  if (t === undefined) {
    skip("transport", "NOT_PERFORMED: no transport block is declared (tls_at, hsts, redirect, session_cookies, outbound); no channel-integrity case can be built");
    return;
  }
  const byId = new Map(cfg.requests.map((r) => [r.id, r]));
  const wanted = (...ids: string[]): boolean => !only?.request_ids || ids.some((x) => only.request_ids!.includes(x));
  const proxyHeaders = t.proxy?.headers ?? {};
  // the channel a correct deployment delivers: HTTPS to the app itself, or the trusted proxy's forwarded HTTPS
  const viaTls: WireOverride = t.tls_at === "proxy" ? { headers: { [XFP]: "https", ...proxyHeaders } } : {};
  const channel = t.tls_at === "proxy" ? `with ${XFP} https${Object.keys(proxyHeaders).length > 0 ? " and the declared proxy headers" : ""}` : "over HTTPS";
  const note = (variant: string, from: string, to: string): MutationNote => ({ pointer: null, in: "wire", variant, from, to });
  const show = (request_id: string, key: string, strategy_id: string, description: string, headers_show: HeadersShow, fail_code: string | undefined, m: MutationNote, o: WireOverride, via_http_port = false): void => {
    const r = byId.get(request_id)!;
    const w = wireFor(cfg, r, o);
    w.observe_transport = true;
    if (via_http_port) w.via_http_port = true;
    push({ family: "TRANSPORT", request_id, principal: r.principal, effect: r.effect, key: `transport:${key}`, strategy_id, test_class: "SECURITY",
      description, expectation: "HEADERS_SHOW", headers_show, ...(fail_code !== undefined ? { fail_code } : {}), mutation: m, steps: [w] });
  };

  if (t.tls_at === "proxy") skip("transport", "NOT_PERFORMED: tls_at 'proxy': TLS termination (the proxy's certificate, protocol versions and ciphers) is enforced by the declared proxy, which is not part of the sandbox");
  else skip("transport", "NOT_PERFORMED: tls_at 'app': the app's own certificate and TLS protocol versions are not tested (the driver does not verify the app's certificate, decision P2)");
  skip("transport", "NOT_PERFORMED: mutual TLS and signed outbound requests cannot be declared yet");

  // HSTS
  if (t.hsts === undefined) skip("transport", "NOT_PERFORMED: HSTS: no transport.hsts {request, min_max_age} is declared");
  else if (wanted(t.hsts.request))
    show(t.hsts.request, "hsts", "ADV-TRANSPORT-HSTS",
      `the response to '${t.hsts.request}' ${channel} must carry Strict-Transport-Security with max-age >= ${t.hsts.min_max_age}${t.hsts.include_subdomains ? " and includeSubDomains" : ""}`,
      { kind: "hsts", min_max_age: t.hsts.min_max_age, include_subdomains: t.hsts.include_subdomains }, undefined, note("hsts", "declared request", channel), viaTls);

  // session cookies
  if (t.session_cookies.length === 0) skip("transport", "NOT_PERFORMED: session cookie flags: no transport.session_cookies are declared");
  for (const sc of t.session_cookies) {
    if (!wanted(sc.set_by)) continue;
    const flags = [sc.secure ? "Secure" : null, sc.http_only ? "HttpOnly" : null, sc.same_site !== undefined ? `SameSite=${sc.same_site}` : null].filter((x) => x !== null);
    show(sc.set_by, `cookie:${sc.name}`, "ADV-TRANSPORT-COOKIE",
      `the session cookie '${sc.name}' set by '${sc.set_by}' ${channel} must carry ${flags.length > 0 ? flags.join(", ") : "the declared attributes"}`,
      { kind: "cookie", name: sc.name, secure: sc.secure, http_only: sc.http_only, ...(sc.same_site !== undefined ? { same_site: sc.same_site } : {}) },
      undefined, note("cookie_flags", "declared request", channel), viaTls);
  }

  // HTTP -> HTTPS redirect and the forwarded protocol
  const rd = t.redirect;
  const untrustedSkip = "untrusted X-Forwarded-Proto";
  if (rd === undefined) {
    skip("transport", "NOT_PERFORMED: HTTP->HTTPS redirect: no transport.redirect {request} is declared");
    skip("transport", `NOT_PERFORMED: ${untrustedSkip}: no transport.redirect {request} is declared (the case expects the redirect)`);
  } else if (wanted(rd.request)) {
    const redirect: HeadersShow = { kind: "redirect", statuses: rd.statuses };
    const want = `a redirect (${rd.statuses.join("/")}) to an https Location`;
    if (t.tls_at === "app") {
      if (rd.http_port === undefined) skip(rd.request, "NOT_PERFORMED: HTTP->HTTPS redirect: tls_at 'app' without transport.redirect.http_port (the plain-HTTP port the target also listens on)");
      else show(rd.request, "redirect", "ADV-TRANSPORT-REDIRECT", `'${rd.request}' over plain HTTP (port ${rd.http_port}) must get ${want}`,
        redirect, "HTTP_NOT_REDIRECTED", note("plain_http", "HTTPS", `HTTP port ${rd.http_port}`), {}, true);
      skip(rd.request, `NOT_APPLICABLE: ${untrustedSkip}: tls_at 'app' (the target terminates TLS itself; no proxy is declared)`);
    } else {
      show(rd.request, "redirect:forwarded_http", "ADV-TRANSPORT-REDIRECT", `'${rd.request}' with ${XFP} http${Object.keys(proxyHeaders).length > 0 ? " and the declared proxy headers" : ""} must get ${want}`,
        redirect, "HTTP_NOT_REDIRECTED", note("forwarded_http", "https", "http"), { headers: { [XFP]: "http", ...proxyHeaders } });
      const r = byId.get(rd.request)!;
      push({ family: "TRANSPORT", request_id: r.id, principal: r.principal, effect: r.effect, key: "transport:redirect:forwarded_https", strategy_id: "ADV-TRANSPORT-REDIRECT",
        test_class: "SECURITY", expectation: "SUCCEED", description: `'${rd.request}' ${channel} must succeed (not redirected)`,
        mutation: note("forwarded_https", "declared request", channel), steps: [wireFor(cfg, r, viaTls)] });
      if (Object.keys(proxyHeaders).length === 0) skip(rd.request, `NOT_PERFORMED: ${untrustedSkip}: no proxy.headers are declared, so a trusted ${XFP} cannot be told from an untrusted one (decision P1)`);
      else show(rd.request, "redirect:untrusted_forwarded_proto", "ADV-TRANSPORT-PROXY",
        `'${rd.request}' with ${XFP} https but WITHOUT the declared proxy headers (an untrusted client) must still get ${want}`,
        redirect, "FORWARDED_PROTO_TRUSTED", note("untrusted_forwarded_proto", "trusted proxy headers", `${XFP} https only`),
        { headers: { [XFP]: "https", ...Object.fromEntries(Object.keys(proxyHeaders).map((k) => [k, null])) } });
    }
  }

  // outbound certificate validation
  if (t.outbound.length === 0) skip("transport", "NOT_PERFORMED: outbound certificate validation: no transport.outbound {dependency, request} is declared");
  for (const ob of t.outbound) {
    const r = byId.get(ob.request)!;
    if (!wanted(r.id, ob.dependency)) continue;
    for (const mode of TLS_CASE_MODES) {
      const bad = wireFor(cfg, r);
      bad.tls_stub = { [ob.dependency]: mode };
      const control = wireFor(cfg, r);
      control.tls_stub = { [ob.dependency]: "valid" };
      push({ family: "TRANSPORT", request_id: r.id, principal: r.principal, effect: r.effect, key: `transport:outbound:${ob.dependency}:${mode}`,
        strategy_id: "ADV-TRANSPORT-OUTBOUND", test_class: "SECURITY", expectation: "TLS_REFUSED", fail_code: "TLS_CERT_NOT_VALIDATED",
        description: `'${r.id}' calling the TLS dependency '${ob.dependency}' presenting ${TLS_MODE_TEXT[mode]} must not send it any request (then the valid certificate as the control)`,
        mutation: { pointer: null, in: "dependency", variant: `tls_${mode}`, from: "valid certificate", to: mode },
        // the bad certificate first: the control's handshake cannot be reused by the judged step (the stub also closes every connection)
        steps: [bad, control], judged: 0, control_step: 1 });
    }
  }
}
