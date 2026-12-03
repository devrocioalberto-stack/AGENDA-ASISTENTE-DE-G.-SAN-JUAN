const crypto = require("crypto");
const TZ = "America/Lima";
let tok = null;

function b64(o) { return Buffer.from(typeof o === "string" ? o : JSON.stringify(o)).toString("base64url"); }

async function token() {
  if (tok && tok.exp > Date.now() + 60000) return tok.v;
  const sa = JSON.parse(process.env.GOOGLE_SERVICE_ACCOUNT_JSON);
  const now = Math.floor(Date.now() / 1000);
  const head = b64({ alg: "RS256", typ: "JWT" });
  const claim = b64({ iss: sa.client_email, scope: "https://www.googleapis.com/auth/calendar", aud: "https://oauth2.googleapis.com/token", iat: now, exp: now + 3600 });
  const sig = crypto.createSign("RSA-SHA256").update(head + "." + claim).sign(sa.private_key, "base64url");
  const r = await fetch("https://oauth2.googleapis.com/token", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion: head + "." + claim + "." + sig })
  });
  const j = await r.json();
  if (!r.ok) throw new Error("auth " + JSON.stringify(j));
  tok = { v: j.access_token, exp: Date.now() + j.expires_in * 1000 };
  return tok.v;
}

async function g(path, opt) {
  const t = await token();
  const url = "https://www.googleapis.com/calendar/v3/calendars/" + encodeURIComponent(process.env.CALENDAR_ID) + path;
  const r = await fetch(url, Object.assign({}, opt, { headers: { Authorization: "Bearer " + t, "Content-Type": "application/json" } }));
  if (r.status === 204) return {};
  const j = await r.json();
  if (!r.ok) throw new Error(JSON.stringify(j));
  return j;
}

function same(a, b) {
  if (!b) return false;
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

function fromEv(e) {
  let s = e.summary || "", hecho = false, cancelada = false, sinDia = false;
  for (;;) {
    if (s.startsWith("HECHO: ")) { hecho = true; s = s.slice(7); }
    else if (s.startsWith("CANCELADA: ")) { cancelada = true; s = s.slice(11); }
    else if (s.startsWith("SIN DÍA: ")) { sinDia = true; s = s.slice(9); }
    else break;
  }
  const d = e.description || "";
  const m = (k) => { const x = d.match(new RegExp("^" + k + ":\\s*(.*)$", "mi")); return x ? x[1].trim() : ""; };
  const st = e.start.dateTime || e.start.date;
  let hora = e.start.dateTime ? st.slice(11, 16) : "";
  if (hora === "00:00") hora = "";
  const i = d.toLowerCase().indexOf("notas:");
  return {
    id: e.id, titulo: s, fecha: st.slice(0, 10), hora, lugar: e.location || "",
    tipo: m("Tipo") || "Pendiente", urgencia: (m("Urgencia") || "media").toLowerCase(),
    notas: i >= 0 ? d.slice(i + 6).trim() : "", hecho, cancelada, sinDia
  };
}

function addDay(f, n) {
  const d = new Date(f + "T00:00:00Z");
  d.setUTCDate(d.getUTCDate() + n);
  return d.toISOString().slice(0, 10);
}

function toEv(b, patch) {
  const pre = (b.cancelada ? "CANCELADA: " : "") + (b.hecho && !b.cancelada ? "HECHO: " : "") + (b.sinDia ? "SIN DÍA: " : "");
  const urg = ["alta", "media", "baja"].includes(b.urgencia) ? b.urgencia : "media";
  const f = /^\d{4}-\d{2}-\d{2}$/.test(b.fecha || "") ? b.fecha : null;
  if (!f) throw new Error("fecha");
  const ev = {
    summary: pre + String(b.titulo || "Sin título").slice(0, 200),
    location: String(b.lugar || "").slice(0, 200),
    description: "Tipo: " + (b.tipo === "Reunión" ? "Reunión" : "Pendiente") + "\nUrgencia: " + urg + "\nNotas: " + String(b.notas || "").slice(0, 1000),
    colorId: (b.hecho || b.cancelada) ? "8" : { alta: "11", media: "5", baja: "10" }[urg]
  };
  const hora = !b.sinDia && /^\d{2}:\d{2}$/.test(b.hora || "") ? b.hora : "";
  if (hora) {
    const end = new Date(Date.parse(f + "T" + hora + ":00Z") + 3600000).toISOString().slice(0, 19);
    ev.start = { dateTime: f + "T" + hora + ":00", timeZone: TZ };
    ev.end = { dateTime: end, timeZone: TZ };
    if (patch) { ev.start.date = null; ev.end.date = null; }
  } else {
    ev.start = { date: f };
    ev.end = { date: addDay(f, 1) };
    if (patch) { ev.start.dateTime = null; ev.end.dateTime = null; }
  }
  return ev;
}

exports.handler = async (event) => {
  const H = { "Content-Type": "application/json" };
  const out = (c, o) => ({ statusCode: c, headers: H, body: JSON.stringify(o) });
  try {
    const hd = event.headers || {};
    const q = event.queryStringParameters || {};
    const okEdit = same(hd["x-edit-code"] || "", process.env.EDIT_CODE);
    if (event.httpMethod === "GET") {
      if (process.env.VIEW_CODE && !okEdit && !same(hd["x-view-code"] || "", process.env.VIEW_CODE)) return out(401, { error: "Código requerido" });
      const p = new URLSearchParams({ singleEvents: "true", orderBy: "startTime", maxResults: "250", timeZone: TZ, timeMin: q.desde, timeMax: q.hasta });
      const j = await g("/events?" + p);
      return out(200, { items: (j.items || []).filter((e) => e.status !== "cancelled").map(fromEv) });
    }
    if (!okEdit) {
      await new Promise((r) => setTimeout(r, 1000));
      return out(401, { error: "Código de edición incorrecto" });
    }
    const b = event.body ? JSON.parse(event.body) : {};
    if (event.httpMethod === "POST") return out(200, fromEv(await g("/events", { method: "POST", body: JSON.stringify(toEv(b, false)) })));
    if (event.httpMethod === "PATCH" && q.id) return out(200, fromEv(await g("/events/" + encodeURIComponent(q.id), { method: "PATCH", body: JSON.stringify(toEv(b, true)) })));
    if (event.httpMethod === "DELETE" && q.id) { await g("/events/" + encodeURIComponent(q.id), { method: "DELETE" }); return out(200, { ok: true }); }
    return out(405, { error: "Método no permitido" });
  } catch (e) {
    console.error(e.message);
    return out(500, { error: "Error del servidor" });
  }
};
