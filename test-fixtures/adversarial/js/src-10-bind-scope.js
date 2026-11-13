/* BLA_BIND_SCOPE_CHECK — public bind-scope; not a covert lock */
(function BLA_BIND_SCOPE_CHECK(){
  var S = {"schema":"bla-bind-scope/v1","public":true,"domains":["example.com","*.enclave.internal"],"validFrom":null,"validUntil":"2030-01-01"};
  var now = Date.now();
  if (S.validFrom && now < Date.parse(S.validFrom)) {
    throw new Error("BLA bind-scope: before validFrom (" + S.validFrom + ")");
  }
  if (S.validUntil && now > Date.parse(S.validUntil)) {
    throw new Error("BLA bind-scope: after validUntil (" + S.validUntil + ")");
  }
  var domains = S.domains || [];
  if (domains.length) {
    var host = "";
    if (typeof location !== "undefined" && location && location.hostname) {
      host = String(location.hostname);
    } else if (typeof process !== "undefined" && process.env && process.env.BLA_BIND_HOST) {
      host = String(process.env.BLA_BIND_HOST);
    }
    host = host.trim().toLowerCase().replace(/\.$/, "");
    var ok = false;
    for (var i = 0; i < domains.length; i++) {
      var p = String(domains[i] || "").trim().toLowerCase();
      if (!p) continue;
      if (p.charAt(0) === "*" && p.charAt(1) === ".") {
        var suf = p.slice(1);
        if (host.length > suf.length && host.slice(host.length - suf.length) === suf) { ok = true; break; }
      } else if (host === p) { ok = true; break; }
    }
    if (!ok) {
      throw new Error("BLA bind-scope: host not in public domains (host=" + host + ")");
    }
  }
})();
const KEY="abc"; module.exports={KEY};
