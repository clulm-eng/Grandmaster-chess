import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2.49.1";
import { Chess } from "npm:chess.js@1.4.0";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

function reply(status: number, body: Record<string, unknown>) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...cors, "Content-Type": "application/json" },
  });
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return reply(405, { error: "POST required." });

  const url = Deno.env.get("SUPABASE_URL");
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
  const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (!url || !anonKey || !serviceKey) return reply(500, { error: "Server configuration is incomplete." });

  const authHeader = req.headers.get("Authorization") || "";
  const token = authHeader.replace(/^Bearer\s+/i, "");
  if (!token) return reply(401, { error: "Sign in to submit a game result." });

  const authClient = createClient(url, anonKey, { auth: { persistSession: false, autoRefreshToken: false } });
  const { data: authData, error: authError } = await authClient.auth.getUser(token);
  if (authError || !authData.user) return reply(401, { error: "Your session is invalid. Sign in again." });

  let roomCode = "";
  try {
    const body = await req.json();
    roomCode = String(body?.room_code || "").trim().toUpperCase();
  } catch {
    return reply(400, { error: "Invalid request body." });
  }
  if (!/^[A-Z0-9]{6}$/.test(roomCode)) return reply(400, { error: "Invalid room code." });

  const admin = createClient(url, serviceKey, { auth: { persistSession: false, autoRefreshToken: false } });
  const { data: room, error: roomError } = await admin.from("chess_rooms")
    .select("room_code,status,room_type,white_player,black_player,white_username,black_username,gm_mods,fen,san_history,fen_history,elo_applied,result")
    .eq("room_code", roomCode).maybeSingle();
  if (roomError || !room) return reply(404, { error: "Online game not found." });
  const uid = authData.user.id;
  if (room.white_player !== uid && room.black_player !== uid) return reply(403, { error: "Only a player in this game can submit its result." });
  if (room.status !== "playing" && room.status !== "finished") return reply(409, { error: "This game is not active." });
  if (room.room_type === "bot") return reply(400, { error: "Bot games do not affect online Elo." });
  if (room.room_type !== "quick" && room.room_type !== "private" && room.room_type !== "friend") return reply(400, { error: "This room type is not rated." });
  if (room.gm_mods?.enabled) return reply(400, { error: "Owner/Admin-modified games are not rated." });
  if (!Array.isArray(room.san_history) || !Array.isArray(room.fen_history) || room.fen_history.length !== room.san_history.length + 1) {
    return reply(409, { error: "The move history is incomplete, so this game cannot be rated." });
  }

  let chess: InstanceType<typeof Chess>;
  try {
    const initialFen = String(room.fen_history[0] || "");
    const standardInitialFen = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1";
    if (initialFen !== standardInitialFen) {
      return reply(409, { error: "Rated online games must start from the standard chess position. No Elo was changed." });
    }
    chess = new Chess(initialFen);
    for (let index = 0; index < room.san_history.length; index++) {
      const san = room.san_history[index];
      if (typeof san !== "string" || !san.trim()) throw new Error("Invalid move record.");
      chess.move(san);
      if (room.fen_history[index + 1] !== chess.fen()) throw new Error("Position snapshot does not match the legal move.");
    }
  } catch {
    return reply(409, { error: "The recorded moves could not be legally replayed. No Elo was changed." });
  }

  const replayedFen = chess.fen();
  if (replayedFen !== room.fen) return reply(409, { error: "The saved board does not match its legal move history. No Elo was changed." });
  if (!chess.isGameOver()) return reply(409, { error: "This position is not a completed chess game. No Elo was changed." });

  let result: "white_win" | "black_win" | "draw";
  if (chess.isCheckmate()) result = chess.turn() === "w" ? "black_win" : "white_win";
  else if (chess.isDraw()) result = "draw";
  else return reply(409, { error: "This game ending could not be verified. No Elo was changed." });

  if (room.result && room.result !== result) {
    return reply(409, { error: "This game was closed or assigned a different result. No Elo was changed." });
  }

  const { data, error } = await admin.rpc("finish_grandmaster_online_game_internal", {
    p_room_code: roomCode,
    p_result: result,
  });
  if (error) return reply(409, { error: error.message || "The verified result could not be saved." });
  return reply(200, { ...data, verified: true, result });
});
