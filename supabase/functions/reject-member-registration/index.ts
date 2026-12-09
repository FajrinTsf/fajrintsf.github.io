const UUID_PATTERN = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;
const DEVELOPMENT_SUPABASE_URL = "https://vyxlbvlsqxpmjwyecxqb.supabase.co";

function jsonResponse(status, payload, corsHeaders) {
  const headers = new Headers(corsHeaders || {});
  headers.set("Content-Type", "application/json; charset=utf-8");
  headers.set("Cache-Control", "no-store");
  return new Response(JSON.stringify(payload), { status: status, headers: headers });
}

function normalizedEmail(value) {
  return typeof value === "string" ? value.trim().toLowerCase() : "";
}

function readJson(text) {
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch (_error) {
    return { message: text };
  }
}

function errorStatus(error) {
  if (!error || typeof error !== "object" || !("status" in error)) return 0;
  return typeof error.status === "number" ? error.status : 0;
}

async function supabaseRequest(baseUrl, path, options) {
  const headers = new Headers({
    apikey: options.apiKey,
    Authorization: "Bearer " + options.bearer,
    Accept: "application/json",
  });
  if (options.body !== undefined) headers.set("Content-Type", "application/json");
  if (options.prefer) headers.set("Prefer", options.prefer);

  const response = await fetch(baseUrl + path, {
    method: options.method || "GET",
    headers: headers,
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  });
  const data = readJson(await response.text());
  if (!response.ok) {
    const error = Object.assign(new Error(
      data && (data.message || data.msg || data.error_description || data.error) ||
      "Supabase request failed",
    ), { status: response.status, data: data });
    throw error;
  }
  return data;
}

function corsHeaders(origin, allowedOrigins) {
  if (!origin || origin === "null" || !allowedOrigins.has(origin)) return null;
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
    "Access-Control-Max-Age": "86400",
    Vary: "Origin",
  };
}

function developmentAllowedOrigins(rawOrigins, isDevelopment) {
  const allowed = new Set();
  if (!isDevelopment) return allowed;

  allowed.add("http://localhost:5500");
  allowed.add("http://127.0.0.1:5500");

  rawOrigins.split(",").forEach(function (value) {
    const origin = value.trim();
    if (!origin) return;
    try {
      const url = new URL(origin);
      if (url.origin !== origin || url.username || url.password || url.pathname !== "/" ||
          url.search || url.hash) return;
      if (url.protocol === "https:") {
        allowed.add(origin);
      } else if (url.protocol === "http:" &&
          (url.hostname === "localhost" || url.hostname === "127.0.0.1") && url.port) {
        allowed.add(origin);
      }
    } catch (_error) {
      return;
    }
  });
  return allowed;
}

async function readLimitedBody(request, maxBytes) {
  if (!request.body) return "";
  const reader = request.body.getReader();
  const decoder = new TextDecoder();
  let bytes = 0;
  let text = "";
  while (true) {
    const part = await reader.read();
    if (part.done) break;
    bytes += part.value.byteLength;
    if (bytes > maxBytes) {
      await reader.cancel();
      const error = new Error("Request body exceeds limit");
      Object.assign(error, { status: 413 });
      throw error;
    }
    text += decoder.decode(part.value, { stream: true });
  }
  return text + decoder.decode();
}

function profilePath(userId) {
  return "/rest/v1/member_profiles?select=user_id,email,approval_status,account_role&user_id=eq." +
    encodeURIComponent(userId);
}

function authUserPath(userId) {
  return "/auth/v1/admin/users/" + encodeURIComponent(userId);
}

function pendingMemberPath(userId) {
  return "/rest/v1/member_profiles?user_id=eq." + encodeURIComponent(userId) +
    "&approval_status=eq.pending&account_role=eq.member";
}

function rollbackPath(userId) {
  return "/rest/v1/member_profiles?user_id=eq." + encodeURIComponent(userId) +
    "&approval_status=eq.rejected&account_role=eq.member";
}

async function getAuthUserOrNull(baseUrl, serviceOptions, userId) {
  try {
    const response = await supabaseRequest(baseUrl, authUserPath(userId), serviceOptions);
    const user = response && response.user ? response.user : response;
    if (!user || user.id !== userId) {
      throw new Error("Auth returned an invalid target user");
    }
    return user;
  } catch (error) {
    if (errorStatus(error) === 404) return null;
    throw error;
  }
}

// Keep deployment JWT verification enabled; this handler independently validates the caller.
Deno.serve(async function (request) {
  const configuredSupabaseUrl = Deno.env.get("SUPABASE_URL") || "";
  const baseUrl = configuredSupabaseUrl.replace(/\/+$/, "");
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY") || "";
  const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
  const isDevelopment = Deno.env.get("BOKUTACHI_ENV") === "development";
  const rawOrigins = Deno.env.get("DEVELOPMENT_ALLOWED_ORIGINS") || "";
  const allowedOrigins = developmentAllowedOrigins(rawOrigins, isDevelopment);
  const origin = request.headers.get("Origin") || "";
  const cors = corsHeaders(origin, allowedOrigins);

  if (!isDevelopment || configuredSupabaseUrl !== DEVELOPMENT_SUPABASE_URL ||
      !baseUrl || !anonKey || !serviceRoleKey || !allowedOrigins.size) {
    return jsonResponse(503, {
      error: "FUNCTION_NOT_CONFIGURED",
      message: "Fungsi Development belum dikonfigurasi dan tidak menjalankan penghapusan.",
    }, cors);
  }
  if (!cors) {
    return jsonResponse(403, {
      error: "ORIGIN_NOT_ALLOWED",
      message: "Origin tidak diizinkan untuk fungsi Development.",
    });
  }
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: cors });
  }
  if (request.method !== "POST") {
    return jsonResponse(405, { error: "METHOD_NOT_ALLOWED", message: "Gunakan POST." }, cors);
  }
  const contentLength = Number(request.headers.get("Content-Length") || 0);
  if (contentLength > 4096) {
    return jsonResponse(413, { error: "BODY_TOO_LARGE", message: "Body permintaan terlalu besar." }, cors);
  }

  const authorization = request.headers.get("Authorization") || "";
  const tokenMatch = authorization.match(/^Bearer\s+(\S+)$/i);
  if (!tokenMatch) {
    return jsonResponse(401, { error: "AUTH_REQUIRED", message: "JWT pengguna diperlukan." }, cors);
  }

  let payload;
  try {
    payload = readJson(await readLimitedBody(request, 4096));
  } catch (_error) {
    if (errorStatus(_error) === 413) {
      return jsonResponse(413, { error: "BODY_TOO_LARGE", message: "Body permintaan terlalu besar." }, cors);
    }
    return jsonResponse(400, { error: "INVALID_JSON", message: "Body JSON tidak valid." }, cors);
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload) ||
      Object.keys(payload).some(function (key) { return key !== "user_id"; }) ||
      typeof payload.user_id !== "string" || !UUID_PATTERN.test(payload.user_id)) {
    return jsonResponse(400, {
      error: "INVALID_TARGET",
      message: "Body hanya boleh berisi user_id UUID yang valid.",
    }, cors);
  }

  try {
    let caller;
    try {
      caller = await supabaseRequest(baseUrl, "/auth/v1/user", {
        apiKey: anonKey,
        bearer: tokenMatch[1],
      });
    } catch (error) {
      const status = errorStatus(error);
      if (status === 401 || status === 403) {
        return jsonResponse(401, { error: "AUTH_REQUIRED", message: "JWT pengguna tidak valid." }, cors);
      }
      return jsonResponse(502, {
        error: "AUTH_CHECK_FAILED",
        message: "Validasi JWT gagal dijangkau; operasi ditutup.",
      }, cors);
    }
    if (!caller || !caller.id) {
      return jsonResponse(401, { error: "AUTH_REQUIRED", message: "JWT pengguna tidak valid." }, cors);
    }

    let callerIsAdmin;
    try {
      callerIsAdmin = await supabaseRequest(baseUrl, "/rest/v1/rpc/is_admin", {
        method: "POST",
        apiKey: anonKey,
        bearer: tokenMatch[1],
        body: {},
      });
    } catch (_error) {
      return jsonResponse(503, {
        error: "ADMIN_CHECK_UNAVAILABLE",
        message: "public.is_admin() tidak dapat diverifikasi; operasi ditutup.",
      }, cors);
    }
    if (callerIsAdmin !== true) {
      return jsonResponse(403, { error: "ADMIN_REQUIRED", message: "Hanya Admin Development." }, cors);
    }

    const serviceOptions = { apiKey: serviceRoleKey, bearer: serviceRoleKey };
    const userId = payload.user_id;
    if (userId === caller.id) {
      return jsonResponse(409, { error: "target_admin", message: "Akun Admin tidak dapat dihapus." }, cors);
    }

    let authUser;
    try {
      authUser = await getAuthUserOrNull(baseUrl, serviceOptions, userId);
    } catch (_error) {
      return jsonResponse(502, {
        error: "TARGET_AUTH_CHECK_FAILED",
        message: "Akun target tidak dapat diverifikasi; operasi ditutup.",
      }, cors);
    }
    if (!authUser) {
      return jsonResponse(404, { error: "TARGET_NOT_FOUND", message: "Akun target tidak ditemukan." }, cors);
    }

    const targetEmail = normalizedEmail(authUser.email);
    if (!targetEmail) {
      return jsonResponse(409, {
        error: "TARGET_EMAIL_UNAVAILABLE",
        message: "Email akun target tidak dapat diverifikasi; akun tidak dihapus.",
      }, cors);
    }
    const profileRows = await supabaseRequest(baseUrl, profilePath(userId), serviceOptions);
    if (!Array.isArray(profileRows) || profileRows.length !== 1) {
      return jsonResponse(409, {
        error: "PROFILE_NOT_UNIQUE",
        message: "Profil target tidak ditemukan atau tidak unik; akun tidak dihapus.",
      }, cors);
    }
    const profile = profileRows[0];
    if (normalizedEmail(profile.email) !== targetEmail) {
      return jsonResponse(409, {
        error: "PROFILE_EMAIL_MISMATCH",
        message: "Email Auth dan profil tidak cocok; akun tidak dihapus.",
      }, cors);
    }
    if (profile.account_role === "admin") {
      return jsonResponse(409, { error: "target_admin", message: "Akun Admin tidak dapat dihapus." }, cors);
    }
    if (profile.account_role !== "member" || profile.approval_status !== "pending") {
      return jsonResponse(409, {
        error: "not_pending",
        message: "Akun bukan anggota berstatus pending; tidak ada perubahan.",
      }, cors);
    }

    let targetIsAdmin;
    try {
      // This target-aware RPC must share public.is_admin()'s authority source; absence fails closed.
      targetIsAdmin = await supabaseRequest(baseUrl, "/rest/v1/rpc/is_admin_target", {
        method: "POST",
        apiKey: serviceRoleKey,
        bearer: serviceRoleKey,
        body: { p_user_id: userId },
      });
    } catch (_error) {
      return jsonResponse(503, {
        error: "TARGET_ADMIN_CHECK_UNAVAILABLE",
        message: "Pemeriksaan Admin target tidak tersedia; operasi ditutup.",
      }, cors);
    }
    if (targetIsAdmin === true) {
      return jsonResponse(409, {
        error: "target_admin",
        message: "Akun Admin tidak dapat dihapus.",
      }, cors);
    }
    if (targetIsAdmin !== false) {
      return jsonResponse(503, {
        error: "TARGET_ADMIN_CHECK_INVALID",
        message: "Pemeriksaan Admin target tidak memberikan hasil valid; operasi ditutup.",
      }, cors);
    }

    // This conditional claim prevents duplicate requests; it is not an Auth/database transaction.
    const claimRows = await supabaseRequest(
      baseUrl,
      pendingMemberPath(userId),
      {
        method: "PATCH",
        apiKey: serviceRoleKey,
        bearer: serviceRoleKey,
        body: { approval_status: "rejected", updated_at: new Date().toISOString() },
        prefer: "return=representation",
      },
    );
    if (!Array.isArray(claimRows) || claimRows.length !== 1) {
      return jsonResponse(409, {
        error: "not_pending",
        message: "Status target berubah; tidak ada akun yang dihapus.",
      }, cors);
    }

    let deleteError = null;
    try {
      await supabaseRequest(
        baseUrl,
        authUserPath(userId),
        Object.assign({}, serviceOptions, { method: "DELETE" }),
      );
    } catch (error) {
      deleteError = error;
    }

    if (deleteError) {
      let authUserAfterFailure;
      try {
        authUserAfterFailure = await getAuthUserOrNull(baseUrl, serviceOptions, userId);
      } catch (_verificationError) {
        return jsonResponse(500, {
          error: "AUTH_DELETE_OUTCOME_UNCERTAIN",
          message: "Hasil penghapusan Auth tidak dapat diverifikasi; perlu audit Admin.",
        }, cors);
      }
      if (authUserAfterFailure) {
        if (!errorStatus(deleteError)) {
          return jsonResponse(500, {
            error: "AUTH_DELETE_OUTCOME_UNCERTAIN",
            message: "Hasil penghapusan Auth belum pasti; status profil dibiarkan terkunci untuk audit Admin.",
          }, cors);
        }
        try {
          const restored = await supabaseRequest(
            baseUrl,
            rollbackPath(userId),
            {
              method: "PATCH",
              apiKey: serviceRoleKey,
              bearer: serviceRoleKey,
              body: { approval_status: "pending", updated_at: new Date().toISOString() },
              prefer: "return=representation",
            },
          );
          const restoredProfile = await supabaseRequest(
            baseUrl,
            profilePath(userId),
            serviceOptions,
          );
          if (Array.isArray(restored) && restored.length === 1 &&
              Array.isArray(restoredProfile) && restoredProfile.length === 1 &&
              restoredProfile[0].approval_status === "pending" &&
              restoredProfile[0].account_role === "member") {
            return jsonResponse(502, {
              error: "AUTH_DELETE_FAILED",
              message: "Auth tidak menghapus akun; profil dipulihkan ke pending.",
            }, cors);
          }
        } catch (_rollbackError) {
          return jsonResponse(500, {
            error: "AUTH_DELETE_AND_ROLLBACK_FAILED",
            message: "Penghapusan gagal dan pemulihan tidak dapat diverifikasi; perlu audit Admin.",
          }, cors);
        }
        return jsonResponse(500, {
          error: "AUTH_DELETE_AND_ROLLBACK_UNVERIFIED",
          message: "Penghapusan gagal dan pemulihan profil tidak dapat diverifikasi; perlu audit Admin.",
        }, cors);
      }
    }

    let remainingAuthUser;
    try {
      remainingAuthUser = await getAuthUserOrNull(baseUrl, serviceOptions, userId);
    } catch (_error) {
      return jsonResponse(500, {
        error: "AUTH_DELETE_UNVERIFIED",
        message: "Auth user mungkin terhapus, tetapi statusnya tidak dapat diverifikasi.",
      }, cors);
    }
    if (remainingAuthUser) {
      return jsonResponse(500, {
        error: "AUTH_DELETE_UNVERIFIED",
        message: "Auth user masih ditemukan; operasi tidak dilaporkan berhasil.",
      }, cors);
    }

    let remainingProfiles;
    try {
      remainingProfiles = await supabaseRequest(baseUrl, profilePath(userId), serviceOptions);
    } catch (_error) {
      return jsonResponse(500, {
        error: "PROFILE_CASCADE_UNVERIFIED",
        message: "Auth user terhapus, tetapi cascade profil tidak dapat diverifikasi.",
      }, cors);
    }
    if (!Array.isArray(remainingProfiles) || remainingProfiles.length !== 0) {
      return jsonResponse(500, {
        error: "PROFILE_CASCADE_UNVERIFIED",
        message: "Auth user terhapus, tetapi profil masih ada; perlu audit Admin.",
      }, cors);
    }

    return jsonResponse(200, { deleted: true, user_id: userId }, cors);
  } catch (_error) {
    return jsonResponse(500, {
      error: "INTERNAL_ERROR",
      message: "Operasi gagal; status tidak dilaporkan berhasil.",
    }, cors);
  }
});
