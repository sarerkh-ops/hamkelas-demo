import { createClient } from "npm:@supabase/supabase-js@2";

const allowedOrigins = new Set(["https://sarerkh-ops.github.io", "http://localhost:8000", "http://127.0.0.1:8000"]);
function cors(origin: string | null) {
  return {
    "Access-Control-Allow-Origin": origin && allowedOrigins.has(origin) ? origin : "https://sarerkh-ops.github.io",
    "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Vary": "Origin",
  };
}
function codeOk(code: string) { return /^[A-Z0-9_-]{4,20}$/.test(code); }
function sameSecret(a: string, b: string) {
  const x = new TextEncoder().encode(a), y = new TextEncoder().encode(b);
  if (x.length !== y.length) return false;
  let diff = 0; for (let i=0;i<x.length;i++) diff |= x[i] ^ y[i];
  return diff === 0;
}
Deno.serve(async (req) => {
  const origin = req.headers.get("origin"), headers = cors(origin);
  if (req.method === "OPTIONS") return new Response("ok", { headers });
  if (origin && !allowedOrigins.has(origin)) return Response.json({ error: "Origin not allowed" }, { status: 403, headers });
  if (req.method !== "POST") return Response.json({ error: "Method not allowed" }, { status: 405, headers });
  try {
    const { setup_token, login_code, display_name, password } = await req.json();
    const expected = Deno.env.get("BOOTSTRAP_TOKEN") ?? "";
    if (!expected || typeof setup_token !== "string" || !sameSecret(setup_token, expected))
      return Response.json({ error: "Invalid setup token" }, { status: 401, headers });
    const code = String(login_code ?? "").trim().toUpperCase();
    const name = String(display_name ?? "").trim();
    if (!codeOk(code) || name.length < 1 || name.length > 60 || typeof password !== "string" || password.length < 12)
      return Response.json({ error: "Use a 4–20 character code, a name up to 60 characters, and a password of at least 12 characters." }, { status: 400, headers });

    const url = Deno.env.get("SUPABASE_URL")!, serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
    const admin = createClient(url, serviceKey, { auth: { autoRefreshToken: false, persistSession: false } });
    const { data: existing, error: listError } = await admin.from("profiles").select("user_id").eq("role", "admin").limit(1);
    if (listError) throw listError;
    if (existing?.length) return Response.json({ error: "An admin already exists; bootstrap is closed." }, { status: 409, headers });

    const email = `u-${code.toLowerCase()}@accounts.hamkelas.app`;
    const { data, error } = await admin.auth.admin.createUser({
      email, password, email_confirm: true, user_metadata: { display_name: name },
    });
    if (error || !data.user) throw error ?? new Error("Could not create admin.");
    const { error: roleError } = await admin.from("profiles").update({ role: "admin", display_name: name }).eq("user_id", data.user.id);
    if (roleError) { await admin.auth.admin.deleteUser(data.user.id); throw roleError; }
    const { error: codeError } = await admin.from("member_access").insert({ user_id: data.user.id, login_code: code });
    if (codeError) { await admin.auth.admin.deleteUser(data.user.id); throw codeError; }
    return Response.json({ ok: true, message: "Admin created. Store the code and password safely; they are not shown again." }, { status: 201, headers });
  } catch (error) {
    console.error("bootstrap-admin failed:", error instanceof Error ? error.message : "unknown");
    return Response.json({ error: "Admin setup failed." }, { status: 500, headers });
  }
});
