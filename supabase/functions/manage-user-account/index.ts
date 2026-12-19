import { createClient } from "npm:@supabase/supabase-js@2";

const ALLOWED_ORIGIN = "https://naskid98.github.io";
const corsHeaders = {
  "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin",
};

function json(status: number, body: Record<string, unknown>) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

function keyFromEnv(primary: string, collection: string): string | null {
  const direct = Deno.env.get(primary);
  if (direct) return direct;
  const raw = Deno.env.get(collection);
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    return parsed.default ?? null;
  } catch {
    return null;
  }
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    const origin = req.headers.get("origin");
    if (origin && origin !== ALLOWED_ORIGIN) return new Response("Forbidden", { status: 403 });
    return new Response("ok", { headers: corsHeaders });
  }
  if (req.method !== "POST") return json(405, { error: "Method not allowed." });

  const origin = req.headers.get("origin");
  if (origin && origin !== ALLOWED_ORIGIN) return json(403, { error: "Origin not allowed." });

  const url = Deno.env.get("SUPABASE_URL");
  const anonKey = keyFromEnv("SUPABASE_ANON_KEY", "SUPABASE_PUBLISHABLE_KEYS");
  const serviceKey = keyFromEnv("SUPABASE_SERVICE_ROLE_KEY", "SUPABASE_SECRET_KEYS");
  if (!url || !anonKey || !serviceKey) {
    return json(500, { error: "Server configuration is incomplete." });
  }

  const authHeader = req.headers.get("Authorization") ?? "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";
  if (!token) return json(401, { error: "Authentication required." });

  const userClient = createClient(url, anonKey, {
    global: { headers: { Authorization: `Bearer ${token}` } },
    auth: { persistSession: false, autoRefreshToken: false },
  });
  const { data: authData, error: authError } = await userClient.auth.getUser(token);
  if (authError || !authData.user) return json(401, { error: "Invalid or expired session." });
  const actorId = authData.user.id;

  const admin = createClient(url, serviceKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });

  const { data: actorAdmin, error: actorAdminError } = await admin
    .from("app_admins").select("user_id").eq("user_id", actorId).maybeSingle();
  if (actorAdminError || !actorAdmin) return json(403, { error: "Administrator access required." });

  let payload: { action?: string; target_user_id?: string; reason?: string };
  try {
    payload = await req.json();
  } catch {
    return json(400, { error: "Invalid JSON request." });
  }

  const action = payload.action;
  const targetId = payload.target_user_id ?? "";
  const reason = (payload.reason ?? "").trim();
  if (action !== "suspend" && action !== "reactivate") {
    return json(400, { error: "Action must be suspend or reactivate." });
  }
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(targetId)) {
    return json(400, { error: "A valid target user ID is required." });
  }
  if (reason.length < 10 || reason.length > 1000) {
    return json(400, { error: "Reason must contain 10 to 1000 characters." });
  }
  if (targetId === actorId) return json(403, { error: "You cannot suspend or reactivate your own admin account." });

  const { data: targetAdmin, error: targetAdminError } = await admin
    .from("app_admins").select("user_id").eq("user_id", targetId).maybeSingle();
  if (targetAdminError) return json(500, { error: "Could not verify target account permissions." });
  if (targetAdmin) return json(403, { error: "Administrator accounts cannot be managed here." });

  const { data: targetUser, error: targetUserError } = await admin.auth.admin.getUserById(targetId);
  if (targetUserError || !targetUser.user) return json(404, { error: "Target account was not found." });

  const { data: currentSuspension, error: statusError } = await admin
    .from("account_suspensions").select("user_id").eq("user_id", targetId).maybeSingle();
  if (statusError) return json(500, { error: "Could not read account status." });

  if (action === "suspend") {
    if (!currentSuspension) {
      const { error: stateError } = await admin.rpc("admin_set_account_suspension", {
        p_actor_id: actorId,
        p_target_user_id: targetId,
        p_action: "suspend",
        p_reason: reason,
      });
      if (stateError) return json(400, { error: stateError.message });
    }

    const { error: banError } = await admin.auth.admin.updateUserById(targetId, {
      ban_duration: "876000h",
    });
    if (banError) {
      return json(502, {
        success: false,
        databaseBlocked: true,
        authBanApplied: false,
        error: "Database access is blocked, but the Auth login ban did not complete. Retry Suspend to synchronize it.",
      });
    }
    return json(200, { success: true, action: "suspend", authBanApplied: true });
  }

  if (!currentSuspension) return json(409, { error: "This account is not currently suspended." });

  const { error: unbanError } = await admin.auth.admin.updateUserById(targetId, {
    ban_duration: "none",
  });
  if (unbanError) {
    return json(502, {
      success: false,
      authUnbanned: false,
      databaseStillBlocked: true,
      error: "The account remains blocked in the database because Auth could not remove the ban. Retry Reactivate.",
    });
  }

  const { error: stateError } = await admin.rpc("admin_set_account_suspension", {
    p_actor_id: actorId,
    p_target_user_id: targetId,
    p_action: "reactivate",
    p_reason: reason,
  });
  if (stateError) {
    return json(502, {
      success: false,
      authUnbanned: true,
      databaseStillBlocked: true,
      error: "Auth ban was removed, but database access is still blocked. Retry Reactivate.",
    });
  }

  return json(200, { success: true, action: "reactivate", authBanRemoved: true });
});
