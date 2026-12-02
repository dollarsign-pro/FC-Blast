import { createClient } from "npm:@supabase/supabase-js@2";

const allowedOrigin = "https://dollarsign-pro.github.io";
const invalidCredentialsMessage = "Username, country, or password is incorrect.";
const internalEmailDomain = "members.touchline.invalid";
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

function internalEmail(username: string): string {
  return username + "@" + internalEmailDomain;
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

  const requestedAction = typeof body.action === "string" ? body.action : "";
  if (requestedAction !== "signup" && requestedAction !== "signin") {
    return jsonResponse({ error: "Invalid account action." }, 400);
  }
  const action = requestedAction;
  const username = typeof body.username === "string" ? body.username.trim().toLowerCase() : "";
  const country = typeof body.country === "string" ? body.country.trim() : "";
  const password = typeof body.password === "string" ? body.password : "";
  if (!/^[a-z0-9_]{3,24}$/.test(username) || country.length < 2 || country.length > 56 ||
      /[\u0000-\u001f]/.test(country) || !password || password.length > 256 ||
      (action === "signup" && password.length < 8)) {
    return jsonResponse({ error: action === "signup" && password.length < 8
      ? "Password must be at least 8 characters."
      : "Enter a valid username, country, and password." }, 400);
  }

  const supabaseUrl = Deno.env.get("SUPABASE_URL");
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
  if (!supabaseUrl || !serviceRoleKey || !anonKey) {
    console.error("Username auth is missing required Supabase environment variables.");
    return jsonResponse({ error: "Account access is temporarily unavailable." }, 503);
  }

  const forwardedAddresses = request.headers.get("x-forwarded-for")?.split(",");
  const ipAddress = request.headers.get("cf-connecting-ip") ||
    request.headers.get("x-real-ip") ||
    forwardedAddresses?.[forwardedAddresses.length - 1].trim() ||
    "unknown";
  const rateLimitKey = await hashClientKey(ipAddress, action + ":" + username);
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
    return jsonResponse({ error: "Account access is temporarily unavailable." }, 503);
  }
  if (!allowed) {
    return jsonResponse({ error: "Too many account requests. Try again in 15 minutes." }, 429);
  }

  let userId: string;
  let email: string;
  if (action === "signup") {
    const { data: existingAccount, error: usernameError } = await adminClient
      .from("touchline_member_accounts")
      .select("user_id")
      .eq("username", username)
      .maybeSingle();
    if (usernameError) {
      console.error("Username availability lookup failed.", usernameError.code || "unknown");
      return jsonResponse({ error: "Account access is temporarily unavailable." }, 503);
    }
    if (existingAccount) {
      return jsonResponse({ error: "That username is already taken." }, 409);
    }

    email = internalEmail(username);
    const { data: created, error: createError } = await adminClient.auth.admin.createUser({
      email,
      password,
      email_confirm: true,
      user_metadata: { username, country }
    });
    if (createError) {
      console.error("Username signup failed.", createError.code || createError.status || "unknown");
      const { data: concurrentAccount, error: concurrentLookupError } = await adminClient
        .from("touchline_member_accounts")
        .select("user_id")
        .eq("username", username)
        .maybeSingle();
      if (concurrentLookupError) {
        console.error("Username conflict lookup failed.", concurrentLookupError.code || "unknown");
        return jsonResponse({ error: "Account access is temporarily unavailable." }, 503);
      }
      if (concurrentAccount || createError.code === "email_exists" || createError.code === "user_already_exists") {
        return jsonResponse({ error: "That username is already taken." }, 409);
      }
      if (createError.code === "weak_password") {
        return jsonResponse({ error: "Choose a stronger password." }, 400);
      }
      return jsonResponse({ error: "Account could not be created. Please try again." }, 400);
    }
    if (!created.user || !created.user.id || !created.user.email) {
      console.error("Username signup returned an incomplete user.");
      return jsonResponse({ error: "Account could not be created. Please try again." }, 503);
    }
    userId = created.user.id;
    email = created.user.email;
  } else {
    const { data: account, error: accountError } = await adminClient
      .from("touchline_member_accounts")
      .select("user_id, country")
      .eq("username", username)
      .maybeSingle();
    if (accountError) {
      console.error("Username lookup failed.", accountError.code || "unknown");
      return jsonResponse({ error: "Account access is temporarily unavailable." }, 503);
    }
    if (!account || typeof account.country !== "string" ||
        account.country.trim().toLowerCase() !== country.toLowerCase()) {
      return jsonResponse({ error: invalidCredentialsMessage }, 401);
    }

    userId = account.user_id;
    const { data: userResult, error: userError } = await adminClient.auth.admin.getUserById(userId);
    if (userError) {
      if (userError.status === 404) {
        return jsonResponse({ error: invalidCredentialsMessage }, 401);
      }
      console.error("Username account lookup failed.", userError.status || "unknown");
      return jsonResponse({ error: "Account access is temporarily unavailable." }, 503);
    }
    if (!userResult.user || !userResult.user.email) {
      return jsonResponse({ error: invalidCredentialsMessage }, 401);
    }
    email = userResult.user.email;
  }

  let authResult = await authClient.auth.signInWithPassword({ email, password });
  if (action === "signin" && authResult.error?.code === "email_not_confirmed") {
    // Upgrade legacy accounts after Supabase verifies the password, without sending email.
    const { error: confirmationError } = await adminClient.auth.admin.updateUserById(userId, {
      email_confirm: true
    });
    if (confirmationError) {
      console.error("Legacy account confirmation failed.", confirmationError.code || confirmationError.status || "unknown");
      return jsonResponse({ error: "Account access is temporarily unavailable." }, 503);
    }
    authResult = await authClient.auth.signInWithPassword({ email, password });
  }

  const { data: authData, error: authError } = authResult;
  if (authError || !authData.session || !authData.user || !authData.user.email_confirmed_at) {
    if (action === "signup") {
      console.error("New username account was created but session creation failed.", authError?.code || "missing_session");
      return jsonResponse({ error: "Account was created, but sign-in failed. Try logging in." }, 503);
    }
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
