import { createClient } from "npm:@supabase/supabase-js@2";

const allowedOrigin = "https://dollarsign-pro.github.io";
const invalidCredentialsMessage = "Invalid username/email or password.";
const corsHeaders = {
  "Access-Control-Allow-Origin": allowedOrigin,
  "Access-Control-Allow-Headers": "apikey, authorization, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin"
};

function jsonResponse(body: Record<string, unknown>, status: number): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" }
  });
}

function normalizeEmail(value: string): string {
  return value.trim().toLowerCase();
}

async function hashClientKey(ipAddress: string, identifier: string): Promise<string> {
  const bytes = new TextEncoder().encode(ipAddress + "\n" + identifier.toLowerCase());
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

Deno.serve(async (request) => {
  const origin = request.headers.get("origin");
  if (origin && origin !== allowedOrigin) {
    return jsonResponse({ error: "Origin is not allowed." }, 403);
  }
  if (request.method === "OPTIONS") {
    return new Response("ok", { headers: corsHeaders });
  }
  if (request.method !== "POST") {
    return jsonResponse({ error: "Method not allowed." }, 405);
  }

  let body: Record<string, unknown>;
  try {
    const bodyText = await request.text();
    if (new TextEncoder().encode(bodyText).byteLength > 4096) {
      return jsonResponse({ error: "Request is too large." }, 413);
    }
    const parsedBody: unknown = JSON.parse(bodyText);
    if (!parsedBody || typeof parsedBody !== "object" || Array.isArray(parsedBody)) {
      return jsonResponse({ error: "Invalid request." }, 400);
    }
    body = parsedBody as Record<string, unknown>;
  } catch {
    return jsonResponse({ error: "Invalid request." }, 400);
  }

  const identifier = typeof body.identifier === "string" ? body.identifier.trim() : "";
  const password = typeof body.password === "string" ? body.password : "";
  const isEmail = identifier.includes("@");
  if (!identifier || identifier.length > 254 || !password || password.length > 256 ||
      (!isEmail && !/^[A-Za-z0-9_]{3,24}$/.test(identifier)) ||
      (isEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(identifier))) {
    return jsonResponse({ error: invalidCredentialsMessage }, 400);
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
  if (!supabaseUrl || !serviceRoleKey || !anonKey) {
    console.error("Username auth is missing required Supabase environment variables.");
    return jsonResponse({ error: "Sign-in is temporarily unavailable." }, 503);
  }

  const forwardedAddresses = request.headers.get("x-forwarded-for")?.split(",");
  const ipAddress = request.headers.get("cf-connecting-ip") ||
    request.headers.get("x-real-ip") ||
    forwardedAddresses?.[forwardedAddresses.length - 1].trim() ||
    "unknown";
  const rateLimitKey = await hashClientKey(ipAddress, identifier);
  const adminClient = createClient(supabaseUrl, serviceRoleKey, {
    auth: { autoRefreshToken: false, persistSession: false }
  });
  const authClient = createClient(supabaseUrl, anonKey, {
    auth: { autoRefreshToken: false, persistSession: false }
  });

  const { data: allowed, error: rateLimitError } = await adminClient.rpc(
    "touchline_check_username_login_rate_limit",
    { p_key: rateLimitKey }
  );
  if (rateLimitError || typeof allowed !== "boolean") {
    console.error("Username auth rate limit check failed.", rateLimitError?.code || "unknown");
    return jsonResponse({ error: "Sign-in is temporarily unavailable." }, 503);
  }
  if (!allowed) {
    return jsonResponse({ error: "Too many sign-in attempts. Try again in 15 minutes." }, 429);
  }

  let email = normalizeEmail(identifier);
  if (!isEmail) {
    const { data: account, error: accountError } = await adminClient
      .from("touchline_member_accounts")
      .select("user_id")
      .eq("username", identifier.toLowerCase())
      .maybeSingle();
    if (accountError) {
      console.error("Username lookup failed.", accountError.code || "unknown");
      return jsonResponse({ error: "Sign-in is temporarily unavailable." }, 503);
    }
    if (!account) {
      return jsonResponse({ error: invalidCredentialsMessage }, 401);
    }

    const { data: userResult, error: userError } = await adminClient.auth.admin.getUserById(account.user_id);
    if (userError) {
      if (userError.status === 404) {
        return jsonResponse({ error: invalidCredentialsMessage }, 401);
      }
      console.error("Username account lookup failed.", userError.status || "unknown");
      return jsonResponse({ error: "Sign-in is temporarily unavailable." }, 503);
    }
    if (!userResult.user.email) {
      return jsonResponse({ error: invalidCredentialsMessage }, 401);
    }
    email = normalizeEmail(userResult.user.email);
  }

  const { data: authData, error: authError } = await authClient.auth.signInWithPassword({ email, password });
  if (authError || !authData.session || !authData.user || !authData.user.email_confirmed_at) {
    return jsonResponse({ error: invalidCredentialsMessage }, 401);
  }

  const session = authData.session;
  return jsonResponse({
    access_token: session.access_token,
    token_type: session.token_type,
    expires_in: session.expires_in,
    expires_at: session.expires_at,
    refresh_token: session.refresh_token,
    user: session.user
  }, 200);
});
