import { createClient } from "npm:@supabase/supabase-js@2";
const allowedOrigins = new Set(["https://sarerkh-ops.github.io", "http://localhost:8000", "http://127.0.0.1:8000"]);
function cors(origin: string | null) {
  return { "Access-Control-Allow-Origin": origin && allowedOrigins.has(origin) ? origin : "https://sarerkh-ops.github.io",
    "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
    "Access-Control-Allow-Methods": "POST, OPTIONS", "Vary": "Origin" };
}
const codeOk = (x: string) => /^[A-Z0-9_-]{4,20}$/.test(x);
function randomPassword() {
  const bytes = crypto.getRandomValues(new Uint8Array(24));
  return btoa(String.fromCharCode(...bytes)).replaceAll("+","-").replaceAll("/","_").replaceAll("=","");
}
function randomCode() {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789", bytes = crypto.getRandomValues(new Uint8Array(8));
  return Array.from(bytes, b => chars[b % chars.length]).join("");
}
Deno.serve(async (req) => {
  const origin = req.headers.get("origin"), headers = cors(origin);
  if (req.method === "OPTIONS") return new Response("ok", { headers });
  if (origin && !allowedOrigins.has(origin)) return Response.json({ error: "Origin not allowed" }, { status: 403, headers });
  if (req.method !== "POST") return Response.json({ error: "Method not allowed" }, { status: 405, headers });
  try {
    const bearer = req.headers.get("Authorization");
    if (!bearer?.startsWith("Bearer ")) return Response.json({ error: "Sign in as an admin first." }, { status: 401, headers });
    const url = Deno.env.get("SUPABASE_URL")!, anon = Deno.env.get("SUPABASE_ANON_KEY")!, serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
    const userClient = createClient(url, anon, { global: { headers: { Authorization: bearer } }, auth: { persistSession: false } });
    const { data: authData, error: authError } = await userClient.auth.getUser();
    if (authError || !authData.user) return Response.json({ error: "Invalid session." }, { status: 401, headers });
    const admin = createClient(url, serviceKey, { auth: { autoRefreshToken: false, persistSession: false } });
    const { data: profile, error: profileError } = await admin.from("profiles").select("role").eq("user_id", authData.user.id).maybeSingle();
    if (profileError) throw profileError;
    if (profile?.role !== "admin") return Response.json({ error: "Only an admin can create member accounts." }, { status: 403, headers });

    const body = await req.json(), displayName = String(body.display_name ?? "").trim(), classId = String(body.class_id ?? "");
    const loginCode = String(body.login_code ?? randomCode()).trim().toUpperCase();
    if (!displayName || displayName.length > 60 || !codeOk(loginCode) || !classId)
      return Response.json({ error: "Enter a member name, valid code, and class." }, { status: 400, headers });
    const { data: classRow, error: classError } = await admin.from("classes").select("id").eq("id", classId).maybeSingle();
    if (classError) throw classError;
    if (!classRow) return Response.json({ error: "Class not found." }, { status: 404, headers });
    const password = randomPassword(), email = `u-${loginCode.toLowerCase()}@accounts.hamkelas.app`;
    const { data: created, error: createError } = await admin.auth.admin.createUser({
      email, password, email_confirm: true, user_metadata: { display_name: displayName },
    });
    if (createError || !created.user) return Response.json({ error: createError?.message ?? "Could not create member." }, { status: 400, headers });
    const userId = created.user.id;
    const { error: codeError } = await admin.from("member_access").insert({ user_id: userId, login_code: loginCode });
    if (codeError) { await admin.auth.admin.deleteUser(userId); return Response.json({ error: "That login code is already in use." }, { status: 409, headers }); }
    const { error: memberError } = await admin.from("class_members").insert({ class_id: classId, user_id: userId });
    if (memberError) { await admin.auth.admin.deleteUser(userId); return Response.json({ error: "Could not add member to the class." }, { status: 500, headers }); }
    return Response.json({ ok: true, member: { display_name: displayName, login_code: loginCode, password } }, { status: 201, headers });
  } catch (error) {
    console.error("create-member failed:", error instanceof Error ? error.message : "unknown");
    return Response.json({ error: "Member account could not be created." }, { status: 500, headers });
  }
});
